internal sealed class RecentQueries
{
    internal sealed record Query(DateTimeOffset Time, string Domain, string Client, string Decision, string? ClientName,
        QueryReason? Reason, bool DashboardCheck);

    private readonly Query?[] entries;
    private long next;
    private long dropped;
    private readonly ResolverLogs? logs;

    public RecentQueries(int capacity, ResolverLogs? logs)
    {
        entries = new Query[capacity];
        this.logs = logs;
    }

    public long Dropped => Interlocked.Read(ref dropped);

    public void Add(string domain, ClientIdentity client, string decision, QueryReason? reason)
    {
        if (!Monitor.TryEnter(entries))
        {
            Interlocked.Increment(ref dropped);
            if (logs is not null && (logs.QueryEnabled || decision == "Failed"))
                logs.RecordQuery(new Query(DateTimeOffset.Now, domain, client.Address.ToString(),
                    decision, client.Name, reason, false));
            return;
        }

        Query query;
        try
        {
            query = new Query(DateTimeOffset.Now, domain, client.Address.ToString(), decision, client.Name, reason, false);
            entries[(int)(next++ % entries.Length)] = query;
        }
        finally
        {
            Monitor.Exit(entries);
        }
        logs?.RecordQuery(query);
    }

    public void AddDashboardCheck(Query query)
    {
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
