using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

internal sealed class Resolver
{
    private sealed record Configuration(DomainFilter Filter, DnsUpstream[] Upstreams, BlockingResponse Blocking,
        AnswerCache Cache, long Generation, LocalRewrites? LocalRewrites, bool DisableIpv6,
        bool NeverForwardPrivateReverseLookups, ClientDnsRecords ClientDnsRecords);
    private Configuration configuration;
    private readonly TimeProvider clock;
    private ResolverLogs? traceLogs;
    private long filteringPausedUntil;
    private static readonly QueryReason PausedReason = new("Network-wide filtering pause", null, null, null);
    private static readonly QueryReason BypassReason = new("Client bypasses DNS filter rules", null, null, null);

    public int FilteringPauseSeconds
    {
        get
        {
            long until = Volatile.Read(ref filteringPausedUntil);
            return until == 0 ? 0 : (int)((Math.Max(0, until - Environment.TickCount64) + 999) / 1000);
        }
    }

    public void SetFilteringPause(int seconds) =>
        Volatile.Write(ref filteringPausedUntil, seconds == 0 ? 0 : Environment.TickCount64 + seconds * 1000L);

    internal DnsUpstream[] Upstreams => Volatile.Read(ref configuration).Upstreams;

    public Resolver(DomainFilter filter, IPEndPoint upstream) : this(filter, upstream, BlockingResponse.Default, TimeProvider.System)
    {
    }

    internal Resolver(DomainFilter filter, IPEndPoint upstream, BlockingResponse blocking, TimeProvider clock)
        : this(filter, [DnsUpstream.Plain(upstream)], blocking, clock, false)
    {
    }

    internal Resolver(DomainFilter filter, IPEndPoint[] upstreams, BlockingResponse blocking, TimeProvider clock)
        : this(filter, upstreams.Select(DnsUpstream.Plain).ToArray(), blocking, clock, false)
    {
    }

    internal Resolver(DomainFilter filter, IPEndPoint[] upstreams, BlockingResponse blocking, TimeProvider clock,
        bool disableIpv6)
        : this(filter, upstreams.Select(DnsUpstream.Plain).ToArray(), blocking, clock, disableIpv6)
    {
    }

    internal Resolver(DomainFilter filter, DnsUpstream[] upstreams, BlockingResponse blocking, TimeProvider clock,
        bool disableIpv6)
        : this(filter, upstreams, blocking, clock, disableIpv6, false)
    {
    }

    internal Resolver(DomainFilter filter, DnsUpstream[] upstreams, BlockingResponse blocking, TimeProvider clock,
        bool disableIpv6, bool neverForwardPrivateReverseLookups)
    {
        this.clock = clock;
        configuration = new Configuration(filter, upstreams, blocking, new AnswerCache(), 2, null, disableIpv6,
            neverForwardPrivateReverseLookups, ClientDnsRecords.Empty);
    }

    public void Update(DomainFilter rules, IPEndPoint upstream, BlockingResponse blocking)
        => Update(rules, [upstream], blocking);

    public void Update(DomainFilter rules, IPEndPoint[] upstreams, BlockingResponse blocking)
        => Update(rules, upstreams.Select(DnsUpstream.Plain).ToArray(), blocking,
            Volatile.Read(ref configuration).DisableIpv6);

    public void Update(DomainFilter rules, IPEndPoint[] upstreams, BlockingResponse blocking, bool disableIpv6)
        => Update(rules, upstreams.Select(DnsUpstream.Plain).ToArray(), blocking, disableIpv6);

    public void Update(DomainFilter rules, DnsUpstream[] upstreams, BlockingResponse blocking, bool disableIpv6)
        => Update(rules, upstreams, blocking, disableIpv6,
            Volatile.Read(ref configuration).NeverForwardPrivateReverseLookups);

    public void Update(DomainFilter rules, DnsUpstream[] upstreams, BlockingResponse blocking, bool disableIpv6,
        bool neverForwardPrivateReverseLookups)
    {
        Configuration previous = Volatile.Read(ref configuration);
        Volatile.Write(ref configuration, new Configuration(rules, upstreams, blocking,
            previous.Upstreams.SequenceEqual(upstreams) && previous.DisableIpv6 == disableIpv6 &&
                previous.NeverForwardPrivateReverseLookups == neverForwardPrivateReverseLookups
                ? previous.Cache : new AnswerCache(), previous.Generation + 2, previous.LocalRewrites, disableIpv6,
            neverForwardPrivateReverseLookups, previous.ClientDnsRecords));
    }

    public void UpdateLocalRewrites(LocalRewrites rewrites) =>
        Volatile.Write(ref configuration, Volatile.Read(ref configuration) with { LocalRewrites = rewrites });

    public void UpdateClientDnsRecords(ClientDnsRecords records) =>
        Volatile.Write(ref configuration, Volatile.Read(ref configuration) with { ClientDnsRecords = records });

    public bool IsClientDnsHostname(string hostname) =>
        Volatile.Read(ref configuration).ClientDnsRecords.Contains(hostname);

    internal DomainFilter CurrentFilter => Volatile.Read(ref configuration).Filter;

    internal bool HasLocalAnswer(string domain, ushort type, ClientIdentity client)
    {
        Configuration active = Volatile.Read(ref configuration);
        return active.ClientDnsRecords.Contains(domain) || (type == 28 && active.DisableIpv6) ||
            (type == 12 && active.NeverForwardPrivateReverseLookups && PrivateReverseLookup.IsPrivate(domain)) ||
            active.LocalRewrites?.Match(domain, type) is not null ||
            active.Filter.Rewrites.Match(domain, type, client) is not null;
    }

    public void SetTraceLogs(ResolverLogs logs) => Volatile.Write(ref traceLogs, logs);
    public int Resolve(Span<byte> query, Span<byte> response, DnsUpstreamSession upstream,
        bool localOnly, bool tcp, RecentQueries? log, IPAddress client)
    {
        Configuration active = Volatile.Read(ref configuration);
        upstream.Configure(active.Upstreams);
        ClientIdentity identity = active.Filter.Clients.Identify(client);
        int length = TryLocal(active, query, response, identity, out int end, out bool cacheable,
            out string? name, out string decision, out RewriteRules.Record? alias,
            out bool skipResponseFilter, out QueryReason? reason, tcp, log is not null);
        string? selectedUpstream = null;
        if (length < 0 && !localOnly)
        {
            bool responseBlocked = false;
            length = alias is null
                ? Forward(active, query, response, upstream, tcp, end, cacheable, skipResponseFilter, identity,
                    log is not null, ref reason, out responseBlocked, out selectedUpstream)
                : ForwardAlias(active, query, response, upstream, tcp, end, alias, out selectedUpstream);
            decision = responseBlocked ? "Blocked by upstream answer" :
                (response[3] & 15) == 2 ? "Failed" : decision == "Cached" ? "Forwarded" : decision;
        }
        if (length > 0 && active.DisableIpv6 && end >= 4 &&
            DnsPacket.U16(query[(end - 4)..]) is 64 or 65)
            length = DnsResponseTransform.RemoveIpv6Hints(response, length);
        if (length > 0 && name is not null)
            log?.Add(name, identity, decision, reason, end >= 4 ? DnsPacket.U16(query[(end - 4)..]) : (ushort)0,
                selectedUpstream);
        return length;
    }

    private int TryLocal(Configuration active, Span<byte> query, Span<byte> response, ClientIdentity client, out int end,
        out bool cacheable, out string? domain, out string decision,
        out RewriteRules.Record? alias, out bool skipResponseFilter, out QueryReason? reason, bool tcp, bool captureName)
    {
        end = 0;
        cacheable = false;
        domain = null;
        alias = null;
        skipResponseFilter = false;
        reason = null;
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
        if (active.DisableIpv6 && questionType == 28)
        {
            decision = "IPv6 disabled";
            return Error(query, response, end, 0);
        }
        if (active.NeverForwardPrivateReverseLookups && questionType == 12 &&
            DnsPacket.U16(query[(end - 2)..]) == 1 && PrivateReverseLookup.IsPrivate(name[..nameLength]))
        {
            decision = "Private reverse lookup";
            return Error(query, response, end, 3);
        }
        bool internetClass = DnsPacket.U16(query[(end - 2)..]) == 1;
        if (internetClass && active.ClientDnsRecords.Contains(name[..nameLength]))
        {
            decision = "Named client";
            if (captureName)
                reason = new QueryReason("Named client DNS hostname", null, null, null);
            ResolverLogs? logs = Volatile.Read(ref traceLogs);
            string? details = logs is not null && logs.TraceLevels.Allows("Resolver", TraceLevel.Debug)
                ? $"Received {RecordTypeName(questionType)} query for '{name[..nameLength]}' from {client.Address}. " +
                    active.ClientDnsRecords.DescribeResolution(name[..nameLength], questionType)
                : null;
            int responseLength = active.ClientDnsRecords.Write(query, response, end, name[..nameLength], questionType,
                active.Blocking.Ttl, tcp);
            if (details is not null)
            {
                string responseCode = (response[3] & 15) switch
                {
                    0 => "NOERROR",
                    3 => "NXDOMAIN",
                    5 => "REFUSED",
                    _ => $"DNS response code {response[3] & 15}"
                };
                logs!.WriteTrace(TraceLevel.Debug, "Resolver", "Named client DNS lookup",
                    $"{details} Response: {responseCode}; {DnsPacket.U16(response[6..])} answer(s).");
            }
            return responseLength;
        }
        long pauseUntil = Volatile.Read(ref filteringPausedUntil);
        bool paused = pauseUntil != 0 && pauseUntil > Environment.TickCount64;
        List<RewriteRules.Record>? localRewrites = client.BypassFilterRules || !internetClass
            ? null : active.LocalRewrites?.Match(name[..nameLength], questionType);
        RuleOrigin? origin = null;
        bool allowlisted = localRewrites is null && !paused && !client.BypassFilterRules &&
            active.Filter.IsAllowlisted(name[..nameLength], questionType, client, out origin);
        List<RewriteRules.Record>? rewrites = localRewrites ?? (allowlisted || client.BypassFilterRules
            ? null : active.Filter.Rewrites.Match(name[..nameLength], questionType, client));
        if (rewrites is not null && internetClass)
        {
            RewriteRules.Record? special = rewrites.Find(static record => record.Type == 5 || record.ResponseCode != 0);
            if (special is null)
            {
                decision = "Rewritten";
                if (captureName && (rewrites.Find(record => record.Type == questionType) ?? rewrites[0]).Origin is { } rewriteOrigin)
                    reason = QueryReason.FromRule(rewriteOrigin);
                return RewriteResponse.Records(query, response, end, rewrites, active.Blocking.Ttl, tcp);
            }
            if (special.ResponseCode != 0)
            {
                decision = "Rewritten";
                if (captureName && special.Origin is { } rewriteOrigin)
                    reason = QueryReason.FromRule(rewriteOrigin);
                return Error(query, response, end, special.ResponseCode);
            }
            if (!name[..nameLength].Equals(special.Value, StringComparison.OrdinalIgnoreCase))
            {
                decision = "Rewritten";
                if (captureName && special.Origin is { } rewriteOrigin)
                    reason = QueryReason.FromRule(rewriteOrigin);
                alias = special;
                return -1;
            }
        }

        bool hostsMatch = false;
        DomainFilter.Action action = paused || allowlisted ? DomainFilter.Action.Allow :
            client.BypassFilterRules ? DomainFilter.Action.Pass :
            active.Filter.Decide(name[..nameLength], questionType, client, out hostsMatch, out origin);
        if (action == DomainFilter.Action.Block)
        {
            decision = "Blocked";
            if (captureName && origin is not null)
                reason = QueryReason.FromRule(origin);
            return hostsMatch && active.Blocking.UsesHostsAddresses
                ? active.Blocking.WriteHosts(query, response, end, active.Filter.GetHostsAddresses(name[..nameLength]), tcp)
                : active.Blocking.Write(query, response, end);
        }

        if (action == DomainFilter.Action.Pass && client.Services is { } services &&
            services.Blocks(name[..nameLength], clock, out RuleOrigin? serviceOrigin))
        {
            decision = "Blocked service";
            if (captureName && serviceOrigin is not null)
                reason = QueryReason.FromRule(serviceOrigin);
            return active.Blocking.Write(query, response, end);
        }

        if (action == DomainFilter.Action.Pass && client.SafeSearchProviders != 0 &&
            internetClass &&
            SafeSearch.Match(name[..nameLength], questionType, client.SafeSearchProviders) is { } safeAnswer)
        {
            decision = "Safe Search";
            if (captureName)
                reason = new QueryReason("Safe Search", null,
                    safeAnswer.Type == 5 || safeAnswer.Type == questionType ? safeAnswer.Value : null, "Safe Search destination");
            if (safeAnswer.Type == 5)
            {
                alias = safeAnswer;
                return -1;
            }
            return safeAnswer.Type == questionType
                ? RewriteResponse.Address(query, response, end, safeAnswer, active.Blocking.Ttl)
                : Error(query, response, end, 0);
        }

        skipResponseFilter = action == DomainFilter.Action.Allow || client.BypassFilterRules;
        if (captureName)
            reason = paused ? PausedReason : client.BypassFilterRules ? BypassReason :
                action == DomainFilter.Action.Allow && origin is not null ? QueryReason.FromRule(origin) : null;
        cacheable = query.Length == end && (query[2] & 0x7e) == 0 &&
            (query[3] & ~0x10) == 0 && DnsPacket.U16(query[6..]) == 0 &&
            DnsPacket.U16(query[8..]) == 0 && DnsPacket.U16(query[10..]) == 0;
        QueryReason? answerReason = null;
        int length = cacheable
            ? active.Cache.Read(query, response, end, active.Filter, active.Generation, skipResponseFilter, client,
                captureName, out answerReason)
            : 0;
        if (length < 0)
        {
            decision = "Blocked by upstream answer";
            reason = answerReason;
            return active.Blocking.Write(query, response, end);
        }
        decision = action == DomainFilter.Action.Allow && !paused ? "Allowed" : "Cached";
        return length > 0 ? length : -1;
    }

    private static string RecordTypeName(ushort type) => type switch
    {
        1 => "A",
        28 => "AAAA",
        _ => $"record type {type}"
    };

    private static int Forward(Configuration active, Span<byte> query, Span<byte> response, DnsUpstreamSession upstream,
        bool tcp, int end, bool cacheable, bool skipResponseFilter, ClientIdentity client, bool capture,
        ref QueryReason? reason, out bool responseBlocked, out string? selectedUpstream)
    {
        responseBlocked = false;
        selectedUpstream = null;
        int length = 0;
        foreach (DnsUpstream server in active.Upstreams)
        {
            length = Exchange(server, query, response, upstream, tcp, end);
            if (length > 0)
                selectedUpstream = server.Setting;
            if (length > 0 && (response[3] & 15) != 2)
                break;
        }
        if (length == 0)
            return Error(query, response, end, 2);

        if (active.DisableIpv6 && DnsPacket.U16(query[(end - 4)..]) is 64 or 65)
            length = DnsResponseTransform.RemoveIpv6Hints(response, length);

        ReadOnlySpan<byte> reply = response[..length];
        if (!skipResponseFilter)
            responseBlocked = ResponseFilter.Blocks(active.Filter, reply, end, client, capture, out reason);
        if (cacheable && length <= 512)
        {
            long verdict = skipResponseFilter || active.Filter.HasClientRules
                ? 0 : active.Generation | (responseBlocked ? 1L : 0L);
            active.Cache.Store(query, reply, end, verdict);
        }
        return responseBlocked ? active.Blocking.Write(query, response, end) : length;
    }

    private static int ForwardAlias(Configuration active, ReadOnlySpan<byte> query, Span<byte> response,
        DnsUpstreamSession upstream, bool tcp, int end, RewriteRules.Record alias, out string? selectedUpstream)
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
            Span<byte> upstreamResponse = buffer.AsSpan(0, response.Length);
            int length = ExchangeUpstreams(active.Upstreams, target, upstreamResponse, upstream, tcp, targetEnd,
                out selectedUpstream);
            return length == 0
                ? Error(query, response, end, 2)
                : RewriteResponse.Alias(query, response, end, alias, upstreamResponse[..length], targetEnd, active.Blocking.Ttl, tcp);
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static int ExchangeUpstreams(DnsUpstream[] upstreams, Span<byte> query, Span<byte> response,
        DnsUpstreamSession upstream, bool tcp, int end, out string? selectedUpstream)
    {
        int length = 0;
        selectedUpstream = null;
        foreach (DnsUpstream server in upstreams)
        {
            length = Exchange(server, query, response, upstream, tcp, end);
            if (length > 0)
                selectedUpstream = server.Setting;
            if (length > 0 && (response[3] & 15) != 2)
                break;
        }
        return length;
    }

    private static int Exchange(DnsUpstream upstream, Span<byte> query, Span<byte> response,
        DnsUpstreamSession session, bool tcp, int end)
    {
        if (upstream.UsesTls)
        {
            int length = session.ExchangeTls(upstream, query, response);
            return length > 0 && Matches(query, response[..length], end) ? length : 0;
        }

        IPEndPoint endpoint = upstream.Addresses[0];
        if (tcp)
            return ForwardTcp(endpoint, query, response, end);
        return ForwardUdp(session.UdpSocket(endpoint), query, response, end);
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


