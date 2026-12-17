using System.Collections.Concurrent;

internal sealed class DashboardStatistics : IDisposable
{
    internal enum Dimension { Hour, Client, Domain, RecordType, Decision, Source }
    internal sealed record Count(string Name, long Value);
    internal sealed record Filter(DateTime FromUtc, DateTime ThroughUtc, string? Client, string? Domain,
        ushort? RecordType, string? Decision, string? Source, Dimension[] GroupBy);
    internal sealed record Group(string[] Values, long Queries, long Blocked);
    internal sealed record Breakdown(long Queries, long Blocked, Group[] Groups);
    internal sealed record Activity(long Total, long Blocked, int ActiveClients,
        (string Label, long Value, long Blocked)[] Hours, Count[] TopClients, Count[] TopDomains, Count[] TopBlockedDomains,
        Count[] Types, Count[] Sources, Count[] BlockAttribution);
    internal sealed record BlockedPair(string Client, string Domain, long Count);
    internal sealed record BlockedClient(string Client, long Total, string Domain, long DomainCount);
    internal sealed record BlockedDistribution(long Total, Count[] Domains, BlockedClient[] Clients, Count[] Sources);

    private readonly record struct Fact(DateTime HourUtc, string Client, string Domain, ushort Type,
        string Decision, string Source, string? BlockSource);

    private sealed class Counter
    {
        public long Value;
        public long Persisted;
    }

    private sealed record FlushEntry(Fact Fact, Counter Counter, long Value, long Delta);
    private sealed record FlushBatch(Guid Id, FlushEntry[] Entries);

    private readonly SqliteActivityStore store;
    private readonly ConcurrentDictionary<Fact, Counter> counters = new();
    private readonly ConcurrentDictionary<Fact, byte> dirty = new();
    private FlushBatch? pendingBatch;
    private int retentionDays = 30;
    private int maintenanceRequested = 1;
    private DateTime nextMaintenance = DateTime.MinValue;
    private DateTime nextMemoryCleanup = DateTime.MinValue;
    private const int MaintenanceIntervalDays = 1;
    private const int InMemoryHours = 48;

    public DashboardStatistics(string root)
    {
        store = new SqliteActivityStore(Path.Combine(root, "statistics"));
    }

    public int RetentionDays
    {
        get => Volatile.Read(ref retentionDays);
        set
        {
            Volatile.Write(ref retentionDays, value);
            Interlocked.Exchange(ref maintenanceRequested, 1);
        }
    }

    public void Record(RecentQueries.Query query)
    {
        if (query.DashboardCheck)
            return;

        DateTime time = query.Time.UtcDateTime;
        var hour = new DateTime(time.Year, time.Month, time.Day, time.Hour, 0, 0, DateTimeKind.Utc);
        string source = query.Upstream ?? (query.Decision == "Cached" ? "Cache" :
            query.Decision == "Failed" ? "Upstream failure" :
            query.Decision is "Forwarded" or "Blocked by upstream answer" ? "Upstream" : "Local rules");
        string? blockSource = query.Decision.StartsWith("Blocked", StringComparison.Ordinal) ? query.Reason?.Source : null;
        var fact = new Fact(hour, query.Client, query.Domain.TrimEnd('.').ToLowerInvariant(), query.Type,
            query.Decision, source, blockSource);
        Counter counter = counters.GetOrAdd(fact, static _ => new Counter());
        Interlocked.Increment(ref counter.Value);
        dirty.TryAdd(fact, 0);
    }

    public Activity Last24Hours() => store.Last24Hours();

    public BlockedDistribution BlockedActivity(string? domain) => BlockedActivity(domain, null);

    public BlockedDistribution BlockedActivity(string? domain, string? source)
    {
        BlockedPair[] pairs = store.BlockedPairs(domain, source, out Count[] sources);
        Count[] domains = pairs.GroupBy(static pair => pair.Domain, StringComparer.Ordinal)
            .Select(static group => new Count(group.Key, group.Sum(static pair => pair.Count)))
            .OrderByDescending(static item => item.Value).ThenBy(static item => item.Name, StringComparer.Ordinal).ToArray();
        BlockedClient[] clients = pairs.GroupBy(static pair => pair.Client, StringComparer.Ordinal)
            .Select(static group =>
            {
                BlockedPair top = group.OrderByDescending(static pair => pair.Count)
                    .ThenBy(static pair => pair.Domain, StringComparer.Ordinal).First();
                return new BlockedClient(group.Key, group.Sum(static pair => pair.Count), top.Domain, top.Count);
            })
            .OrderByDescending(static item => item.Total).ThenBy(static item => item.Client, StringComparer.Ordinal).ToArray();
        return new BlockedDistribution(domains.Sum(static item => item.Value), domains, clients, sources);
    }

    public Breakdown Query(Filter filter) => store.Query(filter);

    public void Flush(DateTime utcNow)
    {
        PersistPendingBatch();
        if (Interlocked.Exchange(ref maintenanceRequested, 0) != 0 || utcNow >= nextMaintenance)
        {
            int keepDays = RetentionDays;
            DateTime cutoff = keepDays >= (utcNow - DateTime.MinValue).TotalDays
                ? DateTime.MinValue : utcNow.AddDays(-keepDays).Date;
            store.Maintain(cutoff);
            nextMaintenance = utcNow.AddDays(MaintenanceIntervalDays);
        }
        if (utcNow >= nextMemoryCleanup)
        {
            RemovePersistedCounters(utcNow.AddHours(-InMemoryHours));
            nextMemoryCleanup = utcNow.AddHours(1);
        }
    }

    public void Dispose() => store.Dispose();

    private void RemovePersistedCounters(DateTime cutoff)
    {
        foreach (Fact fact in counters.Keys)
        {
            if (fact.HourUtc >= cutoff || dirty.ContainsKey(fact) || !counters.TryGetValue(fact, out Counter? counter) ||
                Interlocked.Read(ref counter.Value) != counter.Persisted)
                continue;
            counters.TryRemove(fact, out _);
        }
    }

    private void PersistPendingBatch()
    {
        if (pendingBatch is null)
            pendingBatch = CreateBatch();
        if (pendingBatch is not { } batch)
            return;

        store.Write(batch.Id, batch.Entries.Select(static entry => new SqliteActivityStore.Delta(
            entry.Fact.HourUtc, entry.Fact.Client, entry.Fact.Domain, entry.Fact.Type,
            entry.Fact.Decision, entry.Fact.Source, entry.Fact.BlockSource, entry.Delta)));
        foreach (FlushEntry entry in batch.Entries)
            entry.Counter.Persisted = entry.Value;
        pendingBatch = null;
    }

    private FlushBatch? CreateBatch()
    {
        var entries = new List<FlushEntry>();
        var seen = new HashSet<Fact>();
        foreach (Fact fact in dirty.Keys)
        {
            // Remove the dirty mark before reading the counter so concurrent new work marks it again for the next batch.
            if (!seen.Add(fact) || !dirty.TryRemove(fact, out _) || !counters.TryGetValue(fact, out Counter? counter))
                continue;
            long value = Interlocked.Read(ref counter.Value);
            long delta = value - counter.Persisted;
            if (delta > 0)
                entries.Add(new FlushEntry(fact, counter, value, delta));
        }
        return entries.Count == 0 ? null : new FlushBatch(Guid.NewGuid(), entries.ToArray());
    }
}
