using System.Collections.Concurrent;
using System.Text.Json;

internal sealed class DashboardStatistics
{
    // Queries update memory counters; the background worker writes one atomic daily snapshot per minute.
    internal sealed record Count(string Name, long Value);
    internal sealed record Hour(DateTime Time, long Total, long Blocked, Count[] Clients, Count[] Domains,
        Count[] Types, Count[] Sources);
    internal sealed record Snapshot(DateTime Date, Hour[] Hours);
    internal sealed record Activity(long Total, long Blocked, string[] Clients, (string Label, long Value, long Blocked)[] Hours,
        Count[] TopClients, Count[] TopDomains, Count[] Types, Count[] Sources);

    private sealed class Counter
    {
        public long Value;
        public void Add(long value) => Interlocked.Add(ref Value, value);
    }

    private sealed class HourBucket
    {
        public long Total;
        public long Blocked;
        public readonly ConcurrentDictionary<string, Counter> Clients = new(StringComparer.OrdinalIgnoreCase);
        public readonly ConcurrentDictionary<string, Counter> Domains = new(StringComparer.OrdinalIgnoreCase);
        public readonly ConcurrentDictionary<string, Counter> Types = new(StringComparer.Ordinal);
        public readonly ConcurrentDictionary<string, Counter> Sources = new(StringComparer.OrdinalIgnoreCase);

        public void Add(RecentQueries.Query query, string source)
        {
            Interlocked.Increment(ref Total);
            if (query.Decision.StartsWith("Blocked", StringComparison.Ordinal))
                Interlocked.Increment(ref Blocked);
            Increment(Clients, query.Client);
            Increment(Domains, query.Domain);
            Increment(Types, TypeName(query.Type));
            Increment(Sources, source);
        }

        private static void Increment(ConcurrentDictionary<string, Counter> counts, string name) =>
            counts.GetOrAdd(name, static _ => new Counter()).Add(1);

        public Hour Read(DateTime hour) => new(hour, Interlocked.Read(ref Total), Interlocked.Read(ref Blocked),
            Read(Clients), Read(Domains), Read(Types), Read(Sources));

        private static Count[] Read(ConcurrentDictionary<string, Counter> counts) => counts
            .Select(static item => new Count(item.Key, Interlocked.Read(ref item.Value.Value))).ToArray();
    }

    private static readonly TimeSpan InMemoryWindow = TimeSpan.FromDays(2);
    private const int OverviewDaysToLoad = 2;
    private readonly string directory;
    private readonly ConcurrentDictionary<DateTime, HourBucket> hours = new();
    private readonly ConcurrentDictionary<DateTime, byte> dirtyDays = new();
    private int retentionDays = 30;

    public DashboardStatistics(string root)
    {
        directory = Path.Combine(root, "statistics");
        Directory.CreateDirectory(directory);
        foreach (string temporary in Directory.EnumerateFiles(directory, "*.tmp"))
            File.Delete(temporary);
        LoadRecentDays();
    }

    public int RetentionDays
    {
        get => Volatile.Read(ref retentionDays);
        set => Volatile.Write(ref retentionDays, value);
    }

    public void Record(RecentQueries.Query query)
    {
        if (query.DashboardCheck)
            return;
        DateTime utc = query.Time.UtcDateTime;
        DateTime hour = new(utc.Year, utc.Month, utc.Day, utc.Hour, 0, 0, DateTimeKind.Utc);
        string source = query.Upstream ?? (query.Decision == "Cached" ? "Cache" :
            query.Decision == "Failed" ? "Upstream failure" :
            query.Decision is "Forwarded" or "Blocked by upstream answer" ? "Upstream" : "Local rules");
        hours.GetOrAdd(hour, static _ => new HourBucket()).Add(query, source);
        dirtyDays.TryAdd(hour.Date, 0);
    }

    public Activity Last24Hours()
    {
        DateTime end = DateTime.UtcNow;
        DateTime current = new(end.Year, end.Month, end.Day, end.Hour, 0, 0, DateTimeKind.Utc);
        DateTime start = current.AddHours(-23);
        Hour[] values = hours.Where(item => item.Key >= start && item.Key <= current)
            .Select(item => item.Value.Read(item.Key)).ToArray();
        var byHour = values.ToDictionary(static item => item.Time);
        long total = values.Sum(static item => item.Total);
        long blocked = values.Sum(static item => item.Blocked);
        Count[] clients = Combine(values, static item => item.Clients);
        Count[] domains = Combine(values, static item => item.Domains);
        Count[] types = Combine(values, static item => item.Types);
        Count[] sources = Combine(values, static item => item.Sources);
        var timeline = new (string Label, long Value, long Blocked)[24];
        for (int index = 0; index < timeline.Length; index++)
        {
            DateTime hour = start.AddHours(index);
            bool found = byHour.TryGetValue(hour, out Hour? bucket);
            timeline[index] = (hour.ToLocalTime().ToString("htt", System.Globalization.CultureInfo.InvariantCulture),
                found ? bucket!.Total : 0, found ? bucket!.Blocked : 0);
        }
        return new Activity(total, blocked, clients.Select(static item => item.Name).ToArray(), timeline,
            Top(clients), Top(domains), types, sources);
    }

    public void Flush(DateTime utcNow)
    {
        foreach (DateTime date in dirtyDays.Keys.Where(date => dirtyDays.TryRemove(date, out _)))
        {
            Hour[] snapshot = hours.Where(item => item.Key.Date == date)
                .Select(item => item.Value.Read(item.Key)).OrderBy(static item => item.Time).ToArray();
            string path = Path.Combine(directory, date.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) + ".json");
            string temporary = path + ".tmp";
            try
            {
                byte[] content = JsonSerializer.SerializeToUtf8Bytes(new Snapshot(date, snapshot), StatisticsJson.Default.Snapshot);
                File.WriteAllBytes(temporary, content);
                File.Move(temporary, path, true);
            }
            catch
            {
                dirtyDays.TryAdd(date, 0);
                throw;
            }
            finally
            {
                if (File.Exists(temporary))
                    File.Delete(temporary);
            }
        }

        int keepDays = RetentionDays;
        DateTime cutoff = keepDays >= (utcNow - DateTime.MinValue).TotalDays
            ? DateTime.MinValue : utcNow.AddDays(-keepDays).Date;
        foreach (string file in Directory.EnumerateFiles(directory, "*.json"))
            if (DateTime.TryParseExact(Path.GetFileNameWithoutExtension(file), "yyyy-MM-dd",
                    System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out DateTime date) &&
                date < cutoff)
                File.Delete(file);

        foreach (DateTime hour in hours.Keys)
            if (hour < utcNow.Subtract(InMemoryWindow))
                hours.TryRemove(hour, out _);
    }

    private void LoadRecentDays()
    {
        DateTime today = DateTime.UtcNow.Date;
        for (int offset = 0; offset < OverviewDaysToLoad; offset++)
        {
            DateTime date = today.AddDays(-offset);
            string path = Path.Combine(directory, date.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) + ".json");
            if (!File.Exists(path))
                continue;
            try
            {
                Snapshot? snapshot = JsonSerializer.Deserialize(File.ReadAllBytes(path), StatisticsJson.Default.Snapshot);
                if (snapshot is null)
                    continue;
                foreach (Hour hour in snapshot.Hours)
                    hours[hour.Time] = Restore(hour);
            }
            catch (Exception error) when (error is IOException or JsonException or UnauthorizedAccessException)
            {
                // A corrupt statistics snapshot must not prevent DNS from starting.
            }
        }
    }

    private static HourBucket Restore(Hour hour)
    {
        var result = new HourBucket { Total = hour.Total, Blocked = hour.Blocked };
        Restore(result.Clients, hour.Clients);
        Restore(result.Domains, hour.Domains);
        Restore(result.Types, hour.Types);
        Restore(result.Sources, hour.Sources);
        return result;
    }

    private static void Restore(ConcurrentDictionary<string, Counter> destination, Count[] values)
    {
        foreach (Count value in values)
            destination[value.Name] = new Counter { Value = value.Value };
    }

    private static Count[] Combine(Hour[] hours, Func<Hour, Count[]> select) => hours.SelectMany(select)
        .GroupBy(static item => item.Name, StringComparer.OrdinalIgnoreCase)
        .Select(static group => new Count(group.Key, group.Sum(static item => item.Value)))
        .OrderByDescending(static item => item.Value).ToArray();

    private static Count[] Top(Count[] counts) => counts.OrderByDescending(static item => item.Value).Take(10).ToArray();

    private static string TypeName(ushort type) => type switch
    {
        1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT",
        28 => "AAAA", 33 => "SRV", 64 => "SVCB", 65 => "HTTPS", 255 => "ANY", 0 => "Unknown",
        _ => "TYPE" + type.ToString(System.Globalization.CultureInfo.InvariantCulture)
    };
}
