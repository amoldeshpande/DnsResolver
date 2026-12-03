using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

internal sealed class Resolver
{
    private sealed record Configuration(DomainFilter Filter, IPEndPoint Upstream, AnswerCache Cache, long Generation);
    private Configuration configuration;
    private readonly TimeProvider clock;

    public Resolver(DomainFilter filter, IPEndPoint upstream) : this(filter, upstream, TimeProvider.System)
    {
    }

    internal Resolver(DomainFilter filter, IPEndPoint upstream, TimeProvider clock)
    {
        this.clock = clock;
        configuration = new Configuration(filter, upstream, new AnswerCache(), 2);
    }

    public void Update(DomainFilter rules, IPEndPoint upstream)
    {
        Configuration previous = Volatile.Read(ref configuration);
        Volatile.Write(ref configuration, new Configuration(rules, upstream,
            previous.Upstream.Equals(upstream) ? previous.Cache : new AnswerCache(), previous.Generation + 2));
    }
    public int Resolve(Span<byte> query, Span<byte> response, ref Socket? udp,
        bool localOnly, bool tcp, RecentQueries? log, IPAddress client)
    {
        Configuration active = Volatile.Read(ref configuration);
        ClientIdentity identity = active.Filter.Clients.Identify(client);
        int length = TryLocal(active, query, response, identity, out int end, out bool cacheable,
            out string? name, out string decision, out RewriteRules.Record? alias,
            out bool skipResponseFilter, tcp, log is not null);
        if (length < 0 && !localOnly)
        {
            bool responseBlocked = false;
            length = alias is null
                ? Forward(active, query, response, ref udp, tcp, end, cacheable, skipResponseFilter, identity, out responseBlocked)
                : ForwardAlias(active, query, response, ref udp, tcp, end, alias);
            decision = responseBlocked ? "Blocked by upstream answer" :
                (response[3] & 15) == 2 ? "Failed" : alias is null ? "Forwarded" : "Rewritten";
        }
        if (length > 0 && name is not null)
            log?.Add(name, identity, decision);
        return length;
    }

    private int TryLocal(Configuration active, Span<byte> query, Span<byte> response, ClientIdentity client, out int end,
        out bool cacheable, out string? domain, out string decision,
        out RewriteRules.Record? alias, out bool skipResponseFilter, bool tcp, bool captureName)
    {
        end = 0;
        cacheable = false;
        domain = null;
        alias = null;
        skipResponseFilter = false;
        decision = "Invalid";
        if (query.Length < 12 || (query[2] & 0x80) != 0)
            return 0;

        Span<char> name = stackalloc char[254];
        if (!DnsPacket.ReadQuestion(query, name, out int nameLength, out end))
        {
            query[..12].CopyTo(response);
            response.Slice(4, 2).Clear();
            return DnsPacket.Error(response, 12, 1);
        }

        if ((query[2] & 0x78) != 0)
            return Error(query, response, end, 4);

        if (captureName)
            domain = new string(name[..nameLength]);

        ushort questionType = DnsPacket.U16(query[(end - 4)..]);
        List<RewriteRules.Record>? rewrites = active.Filter.Rewrites.Match(name[..nameLength], questionType, client);
        if (rewrites is not null && DnsPacket.U16(query[(end - 2)..]) == 1)
        {
            RewriteRules.Record? special = rewrites.Find(static record => record.Type == 5 || record.ResponseCode != 0);
            if (special is null)
            {
                decision = "Rewritten";
                return RewriteResponse.Records(query, response, end, rewrites, tcp);
            }
            if (special.ResponseCode != 0)
            {
                decision = "Rewritten";
                return Error(query, response, end, special.ResponseCode);
            }
            if (!name[..nameLength].Equals(special.Value, StringComparison.OrdinalIgnoreCase))
            {
                alias = special;
                return -1;
            }
        }

        DomainFilter.Action action = active.Filter.Decide(name[..nameLength], questionType, client);
        if (action == DomainFilter.Action.Block)
        {
            decision = "Blocked";
            return Error(query, response, end, 3);
        }

        if (action == DomainFilter.Action.Pass && client.Services is { } services &&
            services.Blocks(name[..nameLength], clock))
        {
            decision = "Blocked service";
            return Error(query, response, end, questionType is 1 or 28 or 65 ? (byte)3 : (byte)0);
        }

        skipResponseFilter = action == DomainFilter.Action.Allow;
        cacheable = query.Length == end && (query[2] & 0x7e) == 0 &&
            (query[3] & ~0x10) == 0 && DnsPacket.U16(query[6..]) == 0 &&
            DnsPacket.U16(query[8..]) == 0 && DnsPacket.U16(query[10..]) == 0;
        int length = cacheable
            ? active.Cache.Read(query, response, end, active.Filter, active.Generation, skipResponseFilter, client)
            : 0;
        if (length < 0)
        {
            decision = "Blocked by upstream answer";
            return Error(query, response, end, 3);
        }
        decision = "Cached";
        return length > 0 ? length : -1;
    }

    private static int Forward(Configuration active, Span<byte> query, Span<byte> response, ref Socket? udp,
        bool tcp, int end, bool cacheable, bool skipResponseFilter, ClientIdentity client, out bool responseBlocked)
    {
        responseBlocked = false;
        int length = Exchange(active.Upstream, query, response, ref udp, tcp, end);
        if (length == 0)
            return Error(query, response, end, 2);

        ReadOnlySpan<byte> reply = response[..length];
        responseBlocked = !skipResponseFilter && ResponseFilter.Blocks(active.Filter, reply, end, client);
        if (cacheable && length <= 512)
        {
            long verdict = skipResponseFilter || active.Filter.HasClientRules
                ? 0 : active.Generation | (responseBlocked ? 1L : 0L);
            active.Cache.Store(query, reply, end, verdict);
        }
        return responseBlocked ? Error(query, response, end, 3) : length;
    }

    private static int ForwardAlias(Configuration active, ReadOnlySpan<byte> query, Span<byte> response,
        ref Socket? udp, bool tcp, int end, RewriteRules.Record alias)
    {
        int targetEnd = 12 + alias.Data.Length + 4;
        Span<byte> target = stackalloc byte[targetEnd];
        query[..12].CopyTo(target);
        target.Slice(6, 6).Clear();
        alias.Data.CopyTo(target[12..]);
        query.Slice(end - 4, 4).CopyTo(target[^4..]);
        byte[] buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(response.Length);
        try
        {
            Span<byte> upstream = buffer.AsSpan(0, response.Length);
            int length = Exchange(active.Upstream, target, upstream, ref udp, tcp, targetEnd);
            return length == 0
                ? Error(query, response, end, 2)
                : RewriteResponse.Alias(query, response, end, alias, upstream[..length], targetEnd, tcp);
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static int Exchange(IPEndPoint endpoint, Span<byte> query, Span<byte> response,
        ref Socket? udp, bool tcp, int end)
    {
        if (tcp)
            return ForwardTcp(endpoint, query, response, end);
        if (udp?.RemoteEndPoint is not IPEndPoint peer || !peer.Equals(endpoint))
        {
            udp?.Dispose();
            udp = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            udp.ReceiveTimeout = 500;
            udp.Connect(endpoint);
        }
        return ForwardUdp(udp, query, response, end);
    }

    public static int Unavailable(ReadOnlySpan<byte> query, Span<byte> response)
    {
        Span<char> name = stackalloc char[254];
        return DnsPacket.ReadQuestion(query, name, out _, out int end)
            ? Error(query, response, end, 2) : 0;
    }

    private static int Error(ReadOnlySpan<byte> query, Span<byte> response, int end, byte code)
    {
        query[..end].CopyTo(response);
        return DnsPacket.Error(response, end, code);
    }

    private static int ForwardUdp(Socket upstream, Span<byte> query, Span<byte> response, int end)
    {
        ushort original = DnsPacket.U16(query);
        ushort transaction = (ushort)Random.Shared.Next(65536);
        BinaryPrimitives.WriteUInt16BigEndian(query, transaction);

        try
        {
            upstream.Send(query);
            long deadline = Environment.TickCount64 + 500;
            do
            {
                int length = upstream.Receive(response);
                if (Matches(query, response[..length], end))
                {
                    BinaryPrimitives.WriteUInt16BigEndian(response, original);
                    return length;
                }
            }
            while (Environment.TickCount64 < deadline);
        }
        catch (SocketException)
        {
            return 0;
        }
        finally
        {
            BinaryPrimitives.WriteUInt16BigEndian(query, original);
        }

        return 0;
    }

    private static int ForwardTcp(IPEndPoint upstreamEndpoint, ReadOnlySpan<byte> query, Span<byte> response, int end)
    {
        using var upstream = new Socket(upstreamEndpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        upstream.ReceiveTimeout = 500;
        upstream.SendTimeout = 500;
        upstream.NoDelay = true;
        try
        {
            using var timeout = new CancellationTokenSource(500);
            upstream.ConnectAsync(upstreamEndpoint, timeout.Token).AsTask().GetAwaiter().GetResult();
            DnsTcp.Write(upstream, query);
            int length = DnsTcp.Read(upstream, response);
            return length > 0 && Matches(query, response[..length], end) ? length : 0;
        }
        catch (Exception error) when (error is SocketException or OperationCanceledException)
        {
            return 0;
        }
    }

    private static bool Matches(ReadOnlySpan<byte> query, ReadOnlySpan<byte> response, int end) =>
        response.Length >= end && (response[2] & 0xf8) == 0x80 &&
        DnsPacket.U16(response) == DnsPacket.U16(query) &&
        DnsPacket.U16(response[4..]) == 1 && response[12..end].SequenceEqual(query[12..end]);
}


