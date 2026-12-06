using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

if (args.Length != 1 || !Directory.Exists(args[0]))
{
    Console.Error.WriteLine("Usage: DnsIntegrationChecks <existing work directory>");
    return 2;
}

string run = Path.Combine(Path.GetFullPath(args[0]), "list-refresh-" + Guid.NewGuid().ToString("N"));
Console.WriteLine($"Test files: {run}");
await RunScenario(Path.Combine(run, "manual"), false);
await RunScenario(Path.Combine(run, "scheduled"), true);
await RunUpstreamScenario(Path.Combine(run, "upstreams"));
return 0;

static async Task RunUpstreamScenario(string directory)
{
    Directory.CreateDirectory(directory);
    var loopback = IPAddress.Loopback;
    using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(20));
    using var first = new UdpClient(new IPEndPoint(loopback, 0));
    using var second = new UdpClient(new IPEndPoint(loopback, 0));
    int firstQueries = 0;
    int secondQueries = 0;
    async Task Respond(UdpClient server, bool unavailable, Action received)
    {
        while (!stop.IsCancellationRequested)
        {
            var request = await server.ReceiveAsync(stop.Token);
            received();
            if (unavailable)
                continue;
            byte[] response = [.. request.Buffer];
            response[2] = 0x81;
            response[3] = 0x82;
            await server.SendAsync(response, request.RemoteEndPoint, stop.Token);
        }
    }
    Task firstTask = Task.Run(() => Respond(first, true, () => Interlocked.Increment(ref firstQueries)));
    Task secondTask = Task.Run(() => Respond(second, false, () => Interlocked.Increment(ref secondQueries)));
    int dnsPort;
    using (var reserve = new TcpListener(loopback, 0))
    {
        reserve.Start();
        dnsPort = ((IPEndPoint)reserve.LocalEndpoint).Port;
    }
    var settings = new ServiceState.Edit(first.Client.LocalEndPoint!.ToString()!,
        [second.Client.LocalEndPoint!.ToString()!], "", [], null, null, null);
    var initial = new ServiceState.Data(settings, null, null, null, [], 0, false, 14);
    File.WriteAllText(Path.Combine(directory, "state.json"), JsonSerializer.Serialize(initial, DiskJson.Default.Data));
    using var logs = new ResolverLogs(directory);
    try
    {
        using (var state = new ServiceState(directory, [loopback], dnsPort, logs))
        using (var dns = new DnsServer(state.Resolver, [loopback], dnsPort, 1, null, true))
        {
            var actor = new ResolverLogs.AuditActor("Upstream integration test");
            byte[] request = CreateQuery("fallback.refresh.example");
            byte[] reply = await SendUdp(loopback, dnsPort, request, stop.Token);
            if ((reply[3] & 15) != 2 || Volatile.Read(ref firstQueries) != 1 ||
                Volatile.Read(ref secondQueries) != 1)
                throw new InvalidOperationException("A timed out primary did not fall back to the secondary.");
            var updated = await state.ApplyDashboardChange(edit => edit with
                { FallbackUpstreams = [] }, actor);
            if (!updated)
                throw new InvalidOperationException("Could not remove the test fallback.");
            reply = await SendUdp(loopback, dnsPort, request, stop.Token);
            if ((reply[3] & 15) != 2 || Volatile.Read(ref firstQueries) != 2 ||
                Volatile.Read(ref secondQueries) != 1)
                throw new InvalidOperationException("The primary SERVFAIL did not remain SERVFAIL without a fallback.");
        }
        using (var state = new ServiceState(directory, [loopback], dnsPort, logs))
        using (var dns = new DnsServer(state.Resolver, [loopback], dnsPort, 1, null, true))
        {
            var actor = new ResolverLogs.AuditActor("Upstream integration test");
            if (!await state.ApplyDashboardChange(edit => edit with
                { FallbackUpstreams = [first.Client.LocalEndPoint!.ToString()!] }, actor))
                throw new InvalidOperationException("Could not configure the test fallback.");
            using var failing = new UdpClient(new IPEndPoint(loopback, 0));
            var failingReply = new byte[12];
            failingReply[2] = 0x81;
            failingReply[3] = 0x82;
            failingReply[5] = 1;
            Task failingTask = Task.Run(async () =>
            {
                while (!stop.IsCancellationRequested)
                {
                    var request = await failing.ReceiveAsync(stop.Token);
                    Interlocked.Increment(ref secondQueries);
                    await failing.SendAsync(failingReply, request.RemoteEndPoint, stop.Token);
                }
            });
            byte[] reply = await SendUdp(loopback, dnsPort, CreateQuery("servfail.refresh.example"), stop.Token);
            if ((reply[3] & 15) != 2 || Volatile.Read(ref secondQueries) != 2 ||
                Volatile.Read(ref firstQueries) != 3)
                throw new InvalidOperationException("A fallback SERVFAIL did not proceed to the next server.");
            stop.Cancel();
            try { await failingTask; } catch (OperationCanceledException) { }
        }
        Console.WriteLine("PASS: Timed out primary, SERVFAIL primary, fallback SERVFAIL, and ordered failover.");
    }
    finally
    {
        stop.Cancel();
        try { await firstTask; } catch (OperationCanceledException) { }
        try { await secondTask; } catch (OperationCanceledException) { }
    }
}

static async Task RunScenario(string directory, bool scheduled)
{
    Directory.CreateDirectory(directory);
    var loopback = IPAddress.Loopback;
    using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(scheduled ? 85 : 30));
        using var upstream = new UdpClient(new IPEndPoint(loopback, 0));
    int upstreamQueries = 0;
    Task upstreamTask = Task.Run(async () =>
    {
        while (!stop.IsCancellationRequested)
        {
            var received = await upstream.ReceiveAsync(stop.Token);
            Interlocked.Increment(ref upstreamQueries);
            byte[] answer = [.. received.Buffer, 192, 12, 0, 1, 0, 1, 0, 0, 2, 88, 0, 4, 192, 0, 2, 1];
            answer[2] = 0x81;
            answer[3] = 0x80;
            answer[7] = 1;
            await upstream.SendAsync(answer, received.RemoteEndPoint, stop.Token);
        }
    });

    using var key = RSA.Create(2048);
    var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    var names = new SubjectAlternativeNameBuilder();
    names.AddDnsName("localhost");
    request.CertificateExtensions.Add(names.Build());
    using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
    using var certificate = X509CertificateLoader.LoadPkcs12(generated.Export(X509ContentType.Pkcs12), null);
    using var https = new TcpListener(loopback, 0);
    https.Start();
    string oldDomain = "old.refresh.example";
    string newDomain = "new.refresh.example";
    string recentDomain = "recent.refresh.example";
    string url = $"https://localhost:{((IPEndPoint)https.LocalEndpoint).Port}/rules.txt";
    string recentUrl = url.Replace("/rules.txt", "/recent.txt");
    int requests = 0;
    Task httpsTask = Task.Run(async () =>
    {
        string[] bodies = scheduled
            ? [$"||{newDomain}^\n"]
            : [$"||{oldDomain}^\n", $"||{newDomain}^\n", "! no supported rules\n"];
        foreach (string body in bodies)
        {
            using var connection = await https.AcceptTcpClientAsync(stop.Token);
            Interlocked.Increment(ref requests);
            using var stream = new SslStream(connection.GetStream());
            await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, stop.Token);
            using var reader = new StreamReader(stream, leaveOpen: true);
            if (await reader.ReadLineAsync(stop.Token) != "GET /rules.txt HTTP/1.1")
                throw new InvalidOperationException("Unexpected request to HTTPS fixture.");
            while (await reader.ReadLineAsync(stop.Token) is { Length: > 0 }) { }
            byte[] response = Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}");
            await stream.WriteAsync(response, stop.Token);
        }
        if (scheduled)
        {
            using var unexpected = await https.AcceptTcpClientAsync(stop.Token);
            throw new InvalidOperationException("The scheduler made an extra HTTPS request.");
        }
    });

    int dnsPort;
    using (var reserve = new TcpListener(loopback, 0))
    {
        reserve.Start();
        dnsPort = ((IPEndPoint)reserve.LocalEndpoint).Port;
    }
        var settings = new ServiceState.Edit(upstream.Client.LocalEndPoint!.ToString()!, [], "", [], null, null, null);
    var now = DateTimeOffset.UtcNow;
    Guid dueId = Guid.NewGuid();
    Guid recentId = Guid.NewGuid();
    var oldTime = now.AddHours(-2);
    FilterLists.StoredList[] lists = scheduled
        ? [new(recentId, recentUrl, false, true, oldTime, null, $"||{recentDomain}^", now),
            new(dueId, url, false, true, oldTime, null, $"||{oldDomain}^", oldTime)]
        : [];
    var initialState = new ServiceState.Data(settings, null, null, null, lists, 0, false, 14);
    File.WriteAllText(Path.Combine(directory, "state.json"), JsonSerializer.Serialize(initialState, DiskJson.Default.Data));
    using var logs = new ResolverLogs(directory);
    var actor = new ResolverLogs.AuditActor("Refresh integration test");
    try
    {
        using (var state = new ServiceState(directory, [loopback], dnsPort, logs))
        {
            var clientField = typeof(ServiceState).GetField("client", BindingFlags.Instance | BindingFlags.NonPublic)!;
            ((HttpClient)clientField.GetValue(state)!).Dispose();
            clientField.SetValue(state, new HttpClient(new HttpClientHandler
            {
                AllowAutoRedirect = false,
                UseProxy = false,
                ServerCertificateCustomValidationCallback = (_, candidate, _, _) =>
                    candidate is not null && candidate.GetCertHashString(HashAlgorithmName.SHA256) ==
                        certificate.GetCertHashString(HashAlgorithmName.SHA256)
            }));
            var recent = new RecentQueries(100, null);
            using var dns = new DnsServer(state.Resolver, [loopback], dnsPort, 2, recent, true);
            if (scheduled)
            {
                await Check(oldDomain, false, 3);
                await Check(newDomain, false, 0);
                await Check(recentDomain, false, 3);
                state.SetListRefreshHours(1, actor);
                FilterLists.Row due;
                do
                {
                    if (httpsTask.IsFaulted)
                        await httpsTask;
                    await Task.Delay(20, stop.Token);
                    due = state.Lists.Single(row => row.Id == dueId);
                } while (due.Updated == oldTime || state.ListsBusy);

                if (due.Error is not null || state.ListError is not null || due.Updated is not { } updated)
                    throw new InvalidOperationException("The scheduled refresh did not succeed.");
                foreach (bool tcp in new[] { false, true })
                {
                    await Check(oldDomain, tcp, 0);
                    await Check(newDomain, tcp, 3);
                    await Check(recentDomain, tcp, 3);
                }
                string dashboard = Dashboard.Page("filtering", state, recent, null, false, null, null, null, null);
                int rowStart = dashboard.IndexOf($"<tr><td class=\"mono\">{url}</td>", StringComparison.Ordinal);
                if (rowStart < 0 || !dashboard[rowStart..dashboard.IndexOf("</tr>", rowStart, StringComparison.Ordinal)]
                    .Contains(updated.ToLocalTime().ToString("yyyy-MM-dd HH:mm")))
                    throw new InvalidOperationException("The successful refresh was not visible on the Filtering page.");
                var audit = logs.Files("audit").SelectMany(file => File.ReadLines(file.FullName))
                    .Select(line => JsonSerializer.Deserialize(line, LogJson.Default.Event))
                    .OfType<ResolverLogs.Event>().ToArray();
                var attempt = audit.Single(entry => entry.Actor == "Scheduler" && entry.Action == "Filter list scheduled refresh" &&
                    entry.Outcome == "Before applying" && entry.Detail.Contains(dueId.ToString()));
                if (!audit.Any(entry => entry.ChangeId == attempt.ChangeId && entry.Outcome == "Applied"))
                    throw new InvalidOperationException("The scheduled refresh did not record a successful audit outcome.");
                Console.WriteLine("The scheduled refresh changed DNS answers and updated the dashboard and audit log.");
                await Task.WhenAny(httpsTask, Task.Delay(TimeSpan.FromSeconds(65), stop.Token));
                if (httpsTask.IsCompleted)
                    await httpsTask;
                if (requests != 1 || state.Lists.Single(row => row.Id == recentId).Updated != oldTime)
                    throw new InvalidOperationException("The scheduler refreshed the recent list or repeated the due download.");
                Console.WriteLine("PASS: Only the due list was fetched across two scheduler polls.");
                return;
            }
            await Check(oldDomain, false, 0);
            await Check(newDomain, false, 0);
            await Change(state, new FilterLists.ListChange("add", Guid.Empty, url, false));
            var initial = state.Lists.Single();
            foreach (bool tcp in new[] { false, true })
            {
                await Check(oldDomain, tcp, 3);
                await Check(newDomain, tcp, 0);
            }
            await Change(state, new FilterLists.ListChange("refresh", initial.Id, null, false));
            DateTimeOffset? lastGood = state.Lists.Single().Updated;
            if (lastGood <= initial.Updated)
                throw new InvalidOperationException("Refresh did not advance the successful update time.");
                var rejected = await Change(state, new FilterLists.ListChange("refresh", initial.Id, null, false));
                if (rejected.Error is null || !rejected.Error.Contains("no supported rules", StringComparison.Ordinal) ||
                    rejected.Updated != lastGood)
                throw new InvalidOperationException("The invalid list replaced the last successful update.");
            await httpsTask;
            https.Stop();
            foreach (bool tcp in new[] { false, true })
            {
                await Check(oldDomain, tcp, 0);
                await Check(newDomain, tcp, 3);
            }
            if (Volatile.Read(ref upstreamQueries) != 2)
                throw new InvalidOperationException($"Expected only the two cache-priming upstream queries, got {upstreamQueries}.");

            foreach (bool tcp in new[] { false, true })
            {
                await Check(oldDomain, tcp, 0);
                await Check(newDomain, tcp, 3);
            }
            Console.WriteLine("PASS: Manual HTTPS refresh changed cached results; an invalid refresh preserved them.");
        }

        using var restarted = new ServiceState(directory, [loopback], dnsPort, logs);
        using var restartedDns = new DnsServer(restarted.Resolver, [loopback], dnsPort, 2, null, true);
        foreach (bool tcp in new[] { false, true })
        {
            await Check(oldDomain, tcp, 0);
            await Check(newDomain, tcp, 3);
        }
        Console.WriteLine("PASS: Restart loaded the last good rules with the HTTPS source offline.");
    }
    finally
    {
        stop.Cancel();
        try { await upstreamTask; } catch (OperationCanceledException) { }
        if (scheduled)
        {
            try { await httpsTask; } catch (OperationCanceledException) { }
        }
    }

    async Task<FilterLists.Row> Change(ServiceState state, FilterLists.ListChange change)
    {
        if (!state.ScheduleListChange(change, actor))
            throw new InvalidOperationException("List change was not queued.");
        while (state.ListsBusy)
            await Task.Delay(20, stop.Token);
        var row = state.Lists.Single();
        if (httpsTask.IsFaulted)
            await httpsTask;
        return row;
    }

    async Task Check(string domain, bool tcp, int expectedRcode)
    {
    byte[] packet = CreateQuery(domain);
        byte[] reply;
        if (tcp)
        {
            using var client = new TcpClient();
            await client.ConnectAsync(loopback, dnsPort, stop.Token);
            using var stream = client.GetStream();
            byte[] length = [(byte)(packet.Length >> 8), (byte)packet.Length];
            await stream.WriteAsync(length, stop.Token);
            await stream.WriteAsync(packet, stop.Token);
            await stream.ReadExactlyAsync(length, stop.Token);
            reply = new byte[(length[0] << 8) | length[1]];
            await stream.ReadExactlyAsync(reply, stop.Token);
        }
        else
        {
            using var client = new UdpClient();
            client.Connect(loopback, dnsPort);
            await client.SendAsync(packet, stop.Token);
            reply = (await client.ReceiveAsync(stop.Token)).Buffer;
        }
        int rcode = reply[3] & 15;
        int answers = (reply[6] << 8) | reply[7];
        if (rcode != expectedRcode || answers != (expectedRcode == 0 ? 1 : 0))
            throw new InvalidOperationException($"{domain} {(tcp ? "TCP" : "UDP")}: RCODE {rcode}, answers {answers}.");
        Console.WriteLine($"{domain} {(tcp ? "TCP" : "UDP")} RCODE={rcode} answers={answers}");
    }
}

static byte[] CreateQuery(string domain)
{
    var query = new List<byte>([13, 47, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    foreach (string label in domain.Split('.'))
    {
        query.Add((byte)label.Length);
        query.AddRange(Encoding.ASCII.GetBytes(label));
    }
    query.AddRange([0, 0, 1, 0, 1]);
    return query.ToArray();
}

static async Task<byte[]> SendUdp(IPAddress address, int port, byte[] request, CancellationToken stop)
{
    using var client = new UdpClient();
    client.Connect(address, port);
    await client.SendAsync(request, stop);
    return (await client.ReceiveAsync(stop)).Buffer;
}
