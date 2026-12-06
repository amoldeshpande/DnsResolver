internal sealed class RecentQueries
{
    internal sealed record Query(DateTimeOffset Time, string Domain, string Client, string Decision, string? ClientName,
        QueryReason? Reason, bool DashboardCheck, ushort Type = 0, string? Upstream = null);

    private readonly Query?[] entries;
    private long next;
    private long dropped;
    private readonly ResolverLogs? logs;
    private HashSet<string> excludedDomains = new(StringComparer.OrdinalIgnoreCase);

    public RecentQueries(int capacity, ResolverLogs? logs)
    {
        entries = new Query[capacity];
        this.logs = logs;
    }

    public long Dropped => Interlocked.Read(ref dropped);

    public void SetExcludedDomains(string[] domains)
    {
        var updated = new HashSet<string>(domains.Select(static domain => domain.TrimEnd('.')),
            StringComparer.OrdinalIgnoreCase);
        Volatile.Write(ref excludedDomains, updated);
    }

    public void Add(string domain, ClientIdentity client, string decision, QueryReason? reason,
        ushort type, string? upstream)
    {
        if (Volatile.Read(ref excludedDomains).Contains(domain.TrimEnd('.')))
            return;
        if (!Monitor.TryEnter(entries))
        {
            Interlocked.Increment(ref dropped);
            if (logs is not null)
                logs.RecordQuery(new Query(DateTimeOffset.Now, domain, client.Address.ToString(),
                    decision, client.Name, reason, false, type, upstream));
            return;
        }

        Query query;
        try
        {
            query = new Query(DateTimeOffset.Now, domain, client.Address.ToString(), decision, client.Name, reason,
                false, type, upstream);
            entries[(int)(next++ % entries.Length)] = query;
        }
        finally
        {
            Monitor.Exit(entries);
        }
        logs?.RecordQuery(query);
    }

    public DashboardStatistics Statistics => logs?.Statistics ?? throw new InvalidOperationException("Dashboard statistics are unavailable.");

    public void AddDashboardCheck(Query query)
    {
        if (Volatile.Read(ref excludedDomains).Contains(query.Domain.TrimEnd('.')))
            return;
        lock (entries)
            entries[(int)(next++ % entries.Length)] = query;
        logs?.RecordQuery(query);
    }

    public Query[] Read()
    {
        lock (entries)
        {
            int count = (int)Math.Min(next, entries.Length);
            var result = new Query[count];
            for (int index = 0; index < count; index++)
                result[index] = entries[(int)((next - 1 - index) % entries.Length)]!;
            return result;
        }
    }
}
