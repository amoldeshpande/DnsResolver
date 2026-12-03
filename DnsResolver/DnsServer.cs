using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

internal sealed class DnsServer : IDisposable
{
    private sealed record Pending(Socket Listener, IPEndPoint Client, byte[] Packet, int Length, long Deadline);

    private readonly Resolver resolver;
    private readonly RecentQueries? log;
    private readonly BlockingCollection<Socket> connections = new(64);
    private readonly BlockingCollection<Pending> forwards = new(256);
    private readonly List<Socket> listeners = [];
    private readonly List<Thread> threads = [];
    private readonly bool queueMisses;
    private volatile bool stopping;

    public DnsServer(Resolver resolver, IPAddress[] addresses, int port, int workers,
        RecentQueries? log, bool queueMisses)
    {
        this.resolver = resolver;
        this.log = log;
        this.queueMisses = queueMisses;
        try
        {
            foreach (IPAddress address in addresses)
            {
                Bind(address, port, SocketType.Dgram, ProtocolType.Udp);
                Bind(address, port, SocketType.Stream, ProtocolType.Tcp).Listen(64);
            }
        }
        catch
        {
            Dispose();
            throw;
        }

        foreach (Socket listener in listeners)
        {
            if (listener.SocketType == SocketType.Stream)
                Start(() => AcceptTcp(listener));
            else
            {
                IPAddress any = listener.AddressFamily == AddressFamily.InterNetwork
                    ? IPAddress.Any : IPAddress.IPv6Any;
                int count = any.Equals(IPAddress.Any) ? workers : 1;
                for (int index = 0; index < count; index++)
                    Start(() => ServeUdp(listener, any));
            }
        }

        for (int index = 0; index < Math.Min(workers, 8); index++)
        {
            Start(ServeTcp);
            if (queueMisses)
                Start(ForwardUdp);
        }
    }

    private Socket Bind(IPAddress address, int port, SocketType type, ProtocolType protocol)
    {
        var socket = new Socket(address.AddressFamily, type, protocol);
        listeners.Add(socket);
        socket.ExclusiveAddressUse = true;
        var endpoint = new IPEndPoint(address, port);
        try
        {
            socket.Bind(endpoint);
        }
        catch (SocketException error)
        {
            throw new IOException($"Could not bind DNS {protocol} on {endpoint}: {error.Message}", error);
        }
        return socket;
    }

    private void Start(ThreadStart work)
    {
        var thread = new Thread(work) { IsBackground = true };
        threads.Add(thread);
        thread.Start();
    }

    private void ServeUdp(Socket listener, IPAddress any)
    {
        Socket? upstream = null;
        EndPoint client = new IPEndPoint(any, 0);
        byte[] request = new byte[4096];
        byte[] response = new byte[4096];
        try
        {
            while (!stopping)
            {
                try
                {
                    int length = listener.ReceiveFrom(request, SocketFlags.None, ref client);
                    var endpoint = (IPEndPoint)client;
                    int written = resolver.Resolve(request.AsSpan(0, length), response,
                        ref upstream, queueMisses, false, log, endpoint.Address);
                    if (written < 0)
                    {
                        byte[] copy = ArrayPool<byte>.Shared.Rent(length);
                        request.AsSpan(0, length).CopyTo(copy);
                        bool queued = false;
                        try
                        {
                            queued = forwards.TryAdd(new Pending(listener, endpoint, copy, length,
                                Environment.TickCount64 + 500));
                            if (queued)
                                continue;
                        }
                        finally
                        {
                            if (!queued)
                                ArrayPool<byte>.Shared.Return(copy);
                        }
                        written = Resolver.Unavailable(request.AsSpan(0, length), response);
                    }
                    if (written > 0)
                        listener.SendTo(response.AsSpan(0, written), SocketFlags.None, client);
                }
                catch (Exception error) when (stopping || error is SocketException)
                {
                    if (stopping)
                        break;
                }
            }
        }
        finally
        {
            upstream?.Dispose();
        }
    }

    private void ForwardUdp()
    {
        Socket? upstream = null;
        byte[] response = new byte[4096];
        try
        {
            foreach (Pending job in forwards.GetConsumingEnumerable())
            {
                try
                {
                    if (stopping)
                        continue;
                    Span<byte> packet = job.Packet.AsSpan(0, job.Length);
                    int written = Environment.TickCount64 >= job.Deadline
                        ? Resolver.Unavailable(packet, response)
                        : resolver.Resolve(packet, response, ref upstream, false, false, log, job.Client.Address);
                    if (written > 0)
                        job.Listener.SendTo(response.AsSpan(0, written), SocketFlags.None, job.Client);
                }
                catch (Exception error) when (stopping || error is SocketException)
                {
                    continue;
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(job.Packet);
                }
            }
        }
        finally
        {
            upstream?.Dispose();
        }
    }

    private void AcceptTcp(Socket listener)
    {
        while (!stopping)
        {
            try
            {
                Socket connection = listener.Accept();
                bool queued = false;
                try
                {
                    queued = connections.TryAdd(connection);
                }
                finally
                {
                    if (!queued)
                        connection.Dispose();
                }
            }
            catch (Exception error) when (stopping || error is SocketException)
            {
                if (stopping)
                    break;
            }
        }
    }

    private void ServeTcp()
    {
        byte[] request = new byte[ushort.MaxValue];
        byte[] response = new byte[ushort.MaxValue];
        Socket? unused = null;
        foreach (Socket connection in connections.GetConsumingEnumerable())
        {
            using (connection)
            {
                if (stopping)
                    continue;
                connection.ReceiveTimeout = 1000;
                connection.SendTimeout = 1000;
                connection.NoDelay = true;
                try
                {
                    int length;
                    while (!stopping && (length = DnsTcp.Read(connection, request)) > 0)
                    {
                        int written = resolver.Resolve(request.AsSpan(0, length), response,
                            ref unused, false, true, log, ((IPEndPoint)connection.RemoteEndPoint!).Address);
                        if (written == 0)
                            break;
                        DnsTcp.Write(connection, response.AsSpan(0, written));
                    }
                }
                catch (SocketException)
                {
                    continue;
                }
            }
        }
    }

    public void Dispose()
    {
        stopping = true;
        foreach (Socket listener in listeners)
            listener.Dispose();
        connections.CompleteAdding();
        forwards.CompleteAdding();
        foreach (Thread thread in threads)
            thread.Join(TimeSpan.FromSeconds(3));
    }
}

