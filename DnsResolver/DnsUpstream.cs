using System.Net.Security;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;

internal sealed record DnsUpstream(string Setting, string? ServerName, int Port, IPEndPoint[] Addresses)
{
    public bool UsesTls => ServerName is not null;

    public static DnsUpstream Plain(IPEndPoint endpoint) =>
        new(endpoint.ToString(), null, endpoint.Port, [endpoint]);
}

// A DNS worker owns a session, so it can reuse TLS streams without locking.
internal sealed class DnsUpstreamSession : IDisposable
{
    private sealed class AddressState(IPEndPoint[] endpoints)
    {
        public IPEndPoint[] Endpoints = endpoints;
        public long RefreshAfter;
    }

    private sealed class TlsConnection(Socket socket, SslStream stream) : IDisposable
    {
        public int Exchange(ReadOnlySpan<byte> query, Span<byte> response)
        {
            try
            {
                DnsTcp.Write(stream, query);
                return DnsTcp.Read(stream, response);
            }
            catch (Exception error) when (IsConnectionError(error))
            {
                return 0;
            }
        }

        public void Dispose()
        {
            stream.Dispose();
            socket.Dispose();
        }
    }

    private const int IoTimeoutMilliseconds = 500;
    // Limit repeated system DNS lookups when an encrypted upstream is unavailable.
    private const long AddressRefreshInterval = 30_000;
    private readonly Dictionary<string, AddressState> addresses = new(StringComparer.Ordinal);
    private readonly Dictionary<string, TlsConnection> tls = new(StringComparer.Ordinal);
    private DnsUpstream[]? configured;
    private Socket? udp;
    private IPEndPoint? udpEndpoint;

    public void Configure(DnsUpstream[] upstreams)
    {
        if (ReferenceEquals(configured, upstreams))
            return;

        var active = new HashSet<string>(upstreams.Select(static upstream => upstream.Setting), StringComparer.Ordinal);
        foreach (string setting in addresses.Keys.Where(setting => !active.Contains(setting)).ToArray())
            addresses.Remove(setting);
        foreach (string setting in tls.Keys.Where(setting => !active.Contains(setting)).ToArray())
        {
            tls[setting].Dispose();
            tls.Remove(setting);
        }
        foreach (DnsUpstream upstream in upstreams)
            if (upstream.UsesTls && !addresses.ContainsKey(upstream.Setting))
                addresses.Add(upstream.Setting, new AddressState(upstream.Addresses));

        configured = upstreams;
    }

    public Socket UdpSocket(IPEndPoint endpoint)
    {
        if (udp is null || udpEndpoint is null || !udpEndpoint.Equals(endpoint))
        {
            udp?.Dispose();
            udp = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp)
            {
                ReceiveTimeout = IoTimeoutMilliseconds
            };
            udp.Connect(endpoint);
            udpEndpoint = endpoint;
        }
        return udp;
    }

    public int ExchangeTls(DnsUpstream upstream, ReadOnlySpan<byte> query, Span<byte> response)
    {
        AddressState state = addresses[upstream.Setting];
        if (tls.TryGetValue(upstream.Setting, out TlsConnection? existing))
        {
            int length = existing.Exchange(query, response);
            if (length > 0)
                return length;
            existing.Dispose();
            tls.Remove(upstream.Setting);
        }

        int result = TryAddresses(upstream, state.Endpoints, query, response);
        if (result > 0)
            return result;

        long now = Environment.TickCount64;
        if (now < state.RefreshAfter)
            return 0;
        state.RefreshAfter = now + AddressRefreshInterval;
        try
        {
            state.Endpoints = Dns.GetHostAddresses(upstream.ServerName!)
                .Select(address => new IPEndPoint(address, upstream.Port)).ToArray();
        }
        catch (SocketException)
        {
            return 0;
        }
        return TryAddresses(upstream, state.Endpoints, query, response);
    }

    private int TryAddresses(DnsUpstream upstream, IPEndPoint[] endpoints,
        ReadOnlySpan<byte> query, Span<byte> response)
    {
        foreach (IPEndPoint endpoint in endpoints)
        {
            TlsConnection? connection = Connect(upstream.ServerName!, endpoint);
            if (connection is null)
                continue;
            int length = connection.Exchange(query, response);
            if (length > 0)
            {
                tls[upstream.Setting] = connection;
                return length;
            }
            connection.Dispose();
        }
        return 0;
    }

    private static TlsConnection? Connect(string serverName, IPEndPoint endpoint)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true,
            ReceiveTimeout = IoTimeoutMilliseconds,
            SendTimeout = IoTimeoutMilliseconds
        };
        SslStream? stream = null;
        try
        {
            using var timeout = new CancellationTokenSource(IoTimeoutMilliseconds);
            socket.ConnectAsync(endpoint, timeout.Token).AsTask().GetAwaiter().GetResult();
            stream = new SslStream(new NetworkStream(socket, false));
            stream.ReadTimeout = IoTimeoutMilliseconds;
            stream.WriteTimeout = IoTimeoutMilliseconds;
            stream.AuthenticateAsClient(serverName);
            return new TlsConnection(socket, stream);
        }
        catch (Exception error) when (IsConnectionError(error))
        {
            stream?.Dispose();
            socket.Dispose();
            return null;
        }
    }

    private static bool IsConnectionError(Exception error) =>
        error is SocketException or IOException or AuthenticationException or OperationCanceledException or
            ObjectDisposedException or TimeoutException;

    public void Dispose()
    {
        udp?.Dispose();
        foreach (TlsConnection connection in tls.Values)
            connection.Dispose();
        tls.Clear();
    }
}
