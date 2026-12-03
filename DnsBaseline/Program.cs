using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

int dnsPort = int.Parse(args[0]);
int upstreamPort = int.Parse(args[1]);
int serverPid = int.Parse(args[2]);
int seconds = int.Parse(args[3]);
bool benchmarkRewrites = args.Length == 6 && args[5] == "rewrites";
bool benchmarkHints = args.Length == 6 && args[5] == "hints";
bool benchmarkTypes = args.Length == 6 && args[5] == "types";
bool benchmarkServices = args.Length == 6 && args[5] == "services";
bool benchmarkClients = benchmarkServices || args.Length == 6 && args[5] == "clients";
string clientDomain = benchmarkServices ? "youtube.com" : "client-benchmark.example";
string[] blocked = File.ReadLines(args[4])
    .Select(line => Regex.Match(line, @"^\|\|([a-z0-9.-]+)\^$"))
    .Where(match => match.Success)
    .Select(match => match.Groups[1].Value)
    .Where(name => name.Length < 200 && name.Split('.').All(label => label.Length is > 0 and <= 63))
    .Distinct(StringComparer.Ordinal)
    .Take(256)
    .ToArray();
if (blocked.Length != 256)
    throw new InvalidOperationException("The filter must contain at least 256 simple domain rules.");

var upstream = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
upstream.Bind(new IPEndPoint(IPAddress.Loopback, upstreamPort));
long upstreamQueries = 0;
new Thread(() =>
{
    byte[] packet = new byte[4096];
    EndPoint peer = new IPEndPoint(IPAddress.Any, 0);
    while (true)
    {
        int length = upstream.ReceiveFrom(packet, ref peer);
        int end = 12;
        while (end < length && packet[end] != 0)
            end += packet[end] + 1;
        end += 5;
        if (end > length)
            continue;

        Interlocked.Increment(ref upstreamQueries);
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[7] = 1;
        packet.AsSpan(8, 4).Clear();
        ReadOnlySpan<byte> answer = packet[end - 3] switch
        {
            65 => HintAnswer(),
            28 => Ipv6Answer(),
            _ => [0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1]
        };
        answer.CopyTo(packet.AsSpan(end));
        upstream.SendTo(packet.AsSpan(0, end + answer.Length), SocketFlags.None, peer);
    }
}) { IsBackground = true }.Start();

using var server = Process.GetProcessById(serverPid);
using Socket probe = OpenClient(null);
byte[] probeReply = new byte[4096];
for (int attempt = 0; ; attempt++)
{
    try
    {
        Exchange(probe, Query("cached.benchmark.example", 1), probeReply, 0);
        break;
    }
    catch (SocketException) when (attempt < 20)
    {
        Thread.Sleep(250);
    }
}
foreach (string domain in blocked)
    Exchange(probe, Query(domain, 2), probeReply, 3);

Console.WriteLine("workload,workers,trial,qps,p99_us,server_cpu_cores,server_working_set_mib,upstream_queries,completed");
int sequence = 0;
int[] workerCounts = benchmarkRewrites || benchmarkHints || benchmarkTypes || benchmarkClients ? [8] : [1, 4, 8];
string[] workloads = benchmarkRewrites
    ? ["rewrite-ip", "rewrite-cname", "rewrite-code"]
    : benchmarkHints ? ["hint-cache", "hint-miss"]
    : benchmarkTypes ? ["typed-block", "typed-cache", "typed-miss"]
    : benchmarkClients ? ["client-block", "client-cache", "client-miss"]
    : ["blocked", "cache", "miss", "mixed"];
foreach (int workers in workerCounts)
foreach (string workload in workloads)
{
    Measure(workload, workers, 0, 1);
    for (int trial = 1; trial <= 3; trial++)
        Measure(workload, workers, trial, seconds);
}

void Measure(string workload, int workers, int trial, int duration)
{
    using var start = new ManualResetEventSlim();
    using var ready = new CountdownEvent(workers);
    var histograms = new int[workers][];
    var misses = new int[workers];
    var failures = new Exception?[workers];
    var threads = new Thread[workers];
    long deadline = 0;
    for (int index = 0; index < workers; index++)
    {
        int worker = index;
        threads[index] = new Thread(() =>
        {
            using Socket client = OpenClient(workload == "client-block" ? IPAddress.Parse("127.0.0.2") : null);
            var histogram = histograms[worker] = new int[1_000_001];
            var reply = new byte[4096];
            byte[] cached = Query("cached.benchmark.example", 1);
            byte[][] blockQueries = blocked.Select(name => Query(name, 2)).ToArray();
            byte[] miss = Query("00000000.benchmark.example", 3);
            byte[]? rewrite = workload switch
            {
                "rewrite-ip" => Query("ip.rewrite-benchmark.example", 4),
                "rewrite-cname" => Query("alias.rewrite-benchmark.example", 4),
                _ => null
            };
            byte[][]? codes = workload == "rewrite-code"
                ? [Query("nxdomain.rewrite-benchmark.example", 5),
                   Query("refused.rewrite-benchmark.example", 6),
                   Query("empty.rewrite-benchmark.example", 7)]
                : null;
            bool alias = workload == "rewrite-cname";
            byte[]? hint = workload switch
            {
                "hint-cache" => HintQuery("cached.hint-benchmark.example"),
                "hint-miss" => HintQuery("00000000.hint-benchmark.example"),
                _ => null
            };
            bool freshHint = workload == "hint-miss";
            byte[]? typed = workload switch
            {
                "typed-block" => TypedQuery("cached.type-benchmark.example", 1),
                "typed-cache" => TypedQuery("cached.type-benchmark.example", 28),
                "typed-miss" => TypedQuery("00000000.type-benchmark.example", 28),
                "client-block" or "client-cache" => Query("cached." + clientDomain, 9),
                "client-miss" => Query("00000000." + clientDomain, 9),
                _ => null
            };
            bool freshTyped = workload is "typed-miss" or "client-miss";
            bool scopedBlock = workload is "typed-block" or "client-block";
            ready.Signal();
            start.Wait();
            try
            {
                for (int count = worker; Stopwatch.GetTimestamp() < deadline; count++)
                {
                    string path = workload == "mixed"
                        ? count % 10 < 5 ? "blocked" : count % 10 < 9 ? "cache" : "miss"
                        : workload;
                    long begin = Stopwatch.GetTimestamp();
                    if (typed is not null)
                    {
                        if (freshTyped)
                        {
                            WriteSequence(typed, Interlocked.Increment(ref sequence));
                            misses[worker]++;
                        }
                        if (scopedBlock)
                            Exchange(client, typed, reply, 3);
                        else if (benchmarkClients)
                            Exchange(client, typed, reply, 0);
                        else
                            ExchangeRecord(client, typed, reply, Ipv6Answer());
                    }
                    else if (hint is not null)
                    {
                        if (freshHint)
                        {
                            WriteSequence(hint, Interlocked.Increment(ref sequence));
                            misses[worker]++;
                        }
                        ExchangeRecord(client, hint, reply, HintAnswer());
                    }
                    else if (rewrite is not null)
                    {
                        ExchangeRewrite(client, rewrite, reply, 0, alias ? 2 : 1, alias ? 1 : 44);
                        if (alias)
                            misses[worker]++;
                    }
                    else if (codes is not null)
                    {
                        int index = count % codes.Length;
                        ExchangeRewrite(client, codes[index], reply, index == 0 ? 3 : index == 1 ? 5 : 0, 0, 0);
                    }
                    else if (path == "miss")
                    {
                        WriteSequence(miss, Interlocked.Increment(ref sequence));
                        Exchange(client, miss, reply, 0);
                        misses[worker]++;
                    }
                    else if (path == "blocked")
                        Exchange(client, blockQueries[count % blockQueries.Length], reply, 3);
                    else
                        Exchange(client, cached, reply, 0);
                    long micros = (Stopwatch.GetTimestamp() - begin) * 1_000_000 / Stopwatch.Frequency;
                    histogram[(int)Math.Min(micros, histogram.Length - 1)]++;
                }
            }
            catch (Exception error)
            {
                failures[worker] = error;
            }
        }) { IsBackground = true };
        threads[index].Start();
    }

    ready.Wait();
    server.Refresh();
    TimeSpan beforeCpu = server.TotalProcessorTime;
    if (workload is "cache" or "mixed")
        Exchange(probe, Query("cached.benchmark.example", 1), probeReply, 0);
    if (workload == "hint-cache")
        ExchangeRecord(probe, HintQuery("cached.hint-benchmark.example"), probeReply, HintAnswer());
    if (workload == "typed-cache")
        ExchangeRecord(probe, TypedQuery("cached.type-benchmark.example", 28), probeReply, Ipv6Answer());
    if (workload == "client-cache")
        Exchange(probe, Query("cached." + clientDomain, 9), probeReply, 0);
    long beforeUpstream = Interlocked.Read(ref upstreamQueries);
    long begin = Stopwatch.GetTimestamp();
    deadline = begin + duration * Stopwatch.Frequency;
    start.Set();
    foreach (Thread thread in threads)
        thread.Join();
    double elapsed = Stopwatch.GetElapsedTime(begin).TotalSeconds;
    server.Refresh();
    if (failures.Any(error => error is not null))
        throw new AggregateException(failures.OfType<Exception>());
    long forwarded = Interlocked.Read(ref upstreamQueries) - beforeUpstream;
    if (forwarded != misses.Sum())
        throw new InvalidOperationException($"{workload}: expected {misses.Sum()} upstream queries, saw {forwarded}.");
    if (trial == 0)
        return;

    int completed = histograms.Sum(histogram => histogram.Sum());
    int rank = (int)Math.Ceiling(completed * 0.99);
    int cumulative = 0;
    int p99 = 0;
    for (; cumulative < rank; p99++)
        foreach (int[] histogram in histograms)
            cumulative += histogram[p99];
    double cpu = (server.TotalProcessorTime - beforeCpu).TotalSeconds / elapsed;
    Console.WriteLine(FormattableString.Invariant(
        $"{workload},{workers},{trial},{completed / elapsed:F0},{p99 - 1},{cpu:F2},{server.WorkingSet64 / 1048576.0:F1},{forwarded},{completed}"));
}

Socket OpenClient(IPAddress? source)
{
    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    socket.ReceiveTimeout = 1000;
    if (source is not null)
        socket.Bind(new IPEndPoint(source, 0));
    socket.Connect(IPAddress.Loopback, dnsPort);
    return socket;
}

static byte[] Query(string name, ushort transaction)
{
    byte[] packet = new byte[18 + name.Length];
    BinaryPrimitives.WriteUInt16BigEndian(packet, transaction);
    packet[2] = 1;
    packet[5] = 1;
    int offset = 12;
    foreach (string label in name.Split('.'))
    {
        packet[offset++] = (byte)label.Length;
        offset += System.Text.Encoding.ASCII.GetBytes(label, packet.AsSpan(offset));
    }
    packet[offset + 2] = 1;
    packet[offset + 4] = 1;
    return packet;
}

static void WriteSequence(Span<byte> query, int number)
{
    for (int digit = 20; digit >= 13; digit--)
    {
        query[digit] = (byte)('0' + number % 10);
        number /= 10;
    }
}

static byte[] HintQuery(string name) => TypedQuery(name, 65);

static byte[] TypedQuery(string name, byte type)
{
    byte[] query = Query(name, 8);
    query[^3] = type;
    return query;
}

static ReadOnlySpan<byte> Ipv6Answer() =>
    [192, 12, 0, 28, 0, 1, 0, 0, 1, 44, 0, 16,
     32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

static ReadOnlySpan<byte> HintAnswer() =>
    [192, 12, 0, 65, 0, 1, 0, 0, 1, 44, 0, 31,
     0, 1, 0, 0, 4, 0, 4, 192, 0, 2, 1,
     0, 6, 0, 16, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

static void ExchangeRecord(Socket socket, byte[] query, byte[] reply, ReadOnlySpan<byte> answer)
{
    socket.Send(query);
    int length = socket.Receive(reply);
    if (length != query.Length + answer.Length || reply[0] != query[0] || reply[1] != query[1] ||
        (reply[2] & 0x80) == 0 || (reply[3] & 15) != 0 ||
        BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6, 2)) != 1 ||
        !reply.AsSpan(query.Length, 6).SequenceEqual(answer[..6]) ||
        !reply.AsSpan(query.Length + 10, answer.Length - 10).SequenceEqual(answer[10..]))
        throw new InvalidOperationException("Unexpected DNS record reply.");
}

static void Exchange(Socket socket, byte[] query, byte[] reply, int expectedCode)
{
    ReadOnlySpan<byte> expectedAddress = [192, 0, 2, 1];
    socket.Send(query);
    int length = socket.Receive(reply);
    if (length < 12 || reply[0] != query[0] || reply[1] != query[1] ||
        (reply[2] & 0x80) == 0 || (reply[3] & 15) != expectedCode ||
        (expectedCode == 0 && (reply[7] != 1 || length < query.Length + 16 ||
            !reply.AsSpan(query.Length + 12, 4).SequenceEqual(expectedAddress))))
        throw new InvalidOperationException($"Unexpected DNS reply: expected rcode {expectedCode}, got {reply[3] & 15}, length {length}.");
}

static void ExchangeRewrite(Socket socket, byte[] query, byte[] reply, int code, int answers, int addressLastByte)
{
    ReadOnlySpan<byte> expectedAddress = [192, 0, 2, (byte)addressLastByte];
    socket.Send(query);
    int length = socket.Receive(reply);
    if (length < query.Length || reply[0] != query[0] || reply[1] != query[1] ||
        (reply[2] & 0x80) == 0 || (reply[3] & 15) != code ||
        BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6, 2)) != answers ||
        (answers != 0 && (length < query.Length + 16 ||
            !reply.AsSpan(length - 4, 4).SequenceEqual(expectedAddress))) ||
        (answers == 2 && BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(query.Length + 2, 2)) != 5))
        throw new InvalidOperationException($"Unexpected rewrite reply: expected rcode {code} and {answers} answers.");
}



