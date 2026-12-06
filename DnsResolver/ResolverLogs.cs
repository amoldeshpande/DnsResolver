using System.Collections.Concurrent;
using System.Text.Json;
using System.Threading.Channels;

internal sealed class ResolverLogs : IDisposable
{
    internal sealed record Event(DateTimeOffset Time, string Action, string Actor, string Outcome, string Detail,
        Guid? ChangeId, long Count);
    internal sealed record Disk(long Logs, long Configuration, long Binaries, double? AvailablePercent);
    internal sealed record AuditActor(string Name)
    {
        public static AuditActor Scheduler { get; } = new("Scheduler");
        public static AuditActor From(HttpContext context) =>
            new($"Administrator ({context.Connection.RemoteIpAddress})");
    }

    private readonly RollingLog audit;
    private readonly RollingLog service;
    private readonly RollingLog queries;
    private readonly string root;
    private readonly string directory;
    public DashboardStatistics Statistics { get; }
    private readonly Channel<RecentQueries.Query> queue = Channel.CreateBounded<RecentQueries.Query>(2048);
    private readonly SemaphoreSlim wake = new(0);
    private readonly ConcurrentDictionary<(string Action, string Detail), long> errors = new();
    private readonly Task worker;
    private volatile bool stopping;
    private int disposed;
    private volatile bool queryEnabled;
    private long dropped;
    private long upstreamFailures;
    private int retentionDays = 14;
    private volatile bool maintenanceReady;
    private Disk? disk;
    private string? writeError;
    public bool QueryEnabled { get => queryEnabled; set => queryEnabled = value; }
    public int RetentionDays
    {
        get => Volatile.Read(ref retentionDays);
        set
        {
            Volatile.Write(ref retentionDays, value);
            if (!maintenanceReady)
            {
                maintenanceReady = true;
                wake.Release();
            }
        }
    }
    public long Dropped => Interlocked.Read(ref dropped);
    public Disk? DiskUsage => Volatile.Read(ref disk);
    public string? WriteError => Volatile.Read(ref writeError);

    public ResolverLogs(string root)
    {
        this.root = root;
        directory = Path.Combine(root, "logs");
        Statistics = new DashboardStatistics(root);
        audit = new RollingLog(directory, "audit");
        service = new RollingLog(directory, "service");
        queries = new RollingLog(directory, "queries");
        worker = Task.Run(Work);
    }

    public void RecordQuery(RecentQueries.Query query)
    {
        Statistics.Record(query);
        if (query.Decision == "Failed")
            Interlocked.Increment(ref upstreamFailures);
        if (!queryEnabled)
            return;
        if (!queue.Writer.TryWrite(query))
            Interlocked.Increment(ref dropped);
        else if (queue.Reader.Count == 256)
            wake.Release();
    }

    public void Error(string action, string detail)
    {
        if (detail.Length > 4096)
            detail = detail[..4096];
        var key = (action, detail);
        if (errors.Count >= 64 && !errors.ContainsKey(key))
            key = ("Service errors", "Additional distinct errors occurred.");
        errors.AddOrUpdate(key, 1, static (_, count) => count + 1);
    }

    public void Change(AuditActor actor, string action, string detail, Action apply)
    {
        Guid id = Guid.NewGuid();
        try { Audit(actor, action, "Before applying", detail, id); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            Error("Audit write failed", error.Message);
            throw new IOException("Settings were not changed because the audit log could not be written.", error);
        }
        try { apply(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
        {
            Finish("Failed", error.GetType().Name);
            throw;
        }
        Finish("Applied", "");

        void Finish(string result, string message)
        {
            try { Audit(actor, action, result, message, id); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                Error("Audit result write failed", $"{id}: {error.Message}");
                Volatile.Write(ref writeError, "An audit entry was saved before applying a change. Its outcome could not be written.");
            }
        }
    }

    private void Audit(AuditActor actor, string action, string outcome, string detail, Guid id)
    {
        var entry = new Event(DateTimeOffset.Now, action, actor.Name, outcome, detail, id, 1);
        audit.Write(RollingLog.TextLine(EventLine(entry)), true).GetAwaiter().GetResult();
    }

    public FileInfo[] Files(string kind) => kind switch
    {
        "audit" => audit.Files(), "service" => service.Files(), "queries" => queries.Files(), _ => []
    };

    private async Task Work()
    {
        DateTime nextMaintenance = DateTime.MinValue;
        DateTime nextStatisticsFlush = DateTime.UtcNow.AddMinutes(1);
        do
        {
            await FlushQueries().ConfigureAwait(false);
            await FlushErrors().ConfigureAwait(false);
            DateTime now = DateTime.UtcNow;
            if (now >= nextStatisticsFlush)
            {
                FlushStatistics(now);
                nextStatisticsFlush = now.AddMinutes(1);
            }
            if (maintenanceReady && now >= nextMaintenance)
            {
                Maintain(now);
                nextMaintenance = now.AddMinutes(1);
            }
            if (!stopping && queue.Reader.Count < 256)
                await wake.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        while (!stopping || queue.Reader.Count != 0);
        FlushStatistics(DateTime.UtcNow);
    }

    private void FlushStatistics(DateTime now)
    {
        try { Statistics.Flush(now); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            Error("Dashboard statistics write failed", error.Message);
            Volatile.Write(ref writeError, "Dashboard statistics could not be saved: " + error.Message);
        }
    }

    private async Task FlushQueries()
    {
        using var buffer = new MemoryStream();
        int count = 0;
        while (count < 256 && queue.Reader.TryRead(out var query))
        {
            buffer.Write(RollingLog.TextLine(QueryLine(query)));
            count++;
        }
        if (count == 0)
            return;
        try { await queries.Write(buffer.ToArray(), false).ConfigureAwait(false); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            Interlocked.Add(ref dropped, count);
            Error("DNS query log write failed", error.Message);
        }
    }

    private async Task FlushErrors()
    {
        long failed = Interlocked.Exchange(ref upstreamFailures, 0);
        if (failed != 0)
            errors.AddOrUpdate(("DNS resolution failed", "An upstream exchange failed or returned SERVFAIL."), failed,
                (_, count) => count + failed);
        foreach (var key in errors.Keys)
        {
            if (!errors.TryRemove(key, out long count))
                continue;
            try
            {
                var entry = new Event(DateTimeOffset.Now, key.Action, "Resolver", "Error", key.Detail, null, count);
                await service.Write(RollingLog.TextLine(EventLine(entry)), false).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                errors.AddOrUpdate(key, count, (_, pending) => pending + count);
                Volatile.Write(ref writeError, "The service log could not be written: " + error.Message);
            }
        }
    }

    private void Maintain(DateTime now)
    {
        try
        {
            DateTime cutoff = now.AddDays(-RetentionDays);
            audit.Purge(cutoff);
            service.Purge(cutoff);
            queries.Purge(cutoff);
            var drive = new DriveInfo(Path.GetPathRoot(root)!);
            long total = drive.TotalSize;
            double? availablePercent = total > 0 ? 100d * drive.AvailableFreeSpace / total : null;
            long existingLogs = ExistingFileSize("filter-list-error.log") + ExistingFileSize("startup-error.txt");
            long statisticsBytes = Size(Path.Combine(root, "statistics"), null);
            long logBytes = Size(directory, null) + statisticsBytes + existingLogs;
            long configBytes = Math.Max(0, Size(root, directory) - statisticsBytes - existingLogs);
            long binaries = string.Equals(Path.GetFullPath(AppContext.BaseDirectory).TrimEnd(Path.DirectorySeparatorChar),
                root.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase)
                ? 0 : Size(AppContext.BaseDirectory, root);
            Volatile.Write(ref disk, new Disk(logBytes, configBytes, binaries, availablePercent));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            Error("Log maintenance failed", error.Message);
        }
    }

    private static string EventLine(Event entry)
    {
        string level = entry.Outcome == "Error" ? "ERROR" : "AUDIT";
        string line = $"{LogTime(entry.Time)} | {level} | Action: {LogField(entry.Action)} | Who: {LogField(entry.Actor)} | Result: {LogField(entry.Outcome)} | Details: {LogField(entry.Detail.Length == 0 ? "-" : entry.Detail)}";
        if (entry.ChangeId is { } id)
            line += $" | Change ID: {id:D}";
        if (entry.Count > 1)
            line += $" | Count: {entry.Count}";
        return line;
    }

    private static string QueryLine(RecentQueries.Query query)
    {
        string client = query.ClientName is { Length: > 0 } name
            ? $"{LogField(name)} ({LogField(query.Client)})" : LogField(query.Client);
        string source = query.Upstream ?? (query.Decision == "Cached" ? "Cache" :
            query.Decision == "Failed" ? "Upstream failure" :
            query.Decision is "Forwarded" or "Blocked by upstream answer" ? "Upstream" : "Local rules");
        string detail = query.DashboardCheck ? "Dashboard check" : "-";
        if (query.Reason is { } reason)
        {
            var parts = new List<string> { LogField(reason.Source) };
            if (reason.Rule is { Length: > 0 })
                parts.Add("Rule: " + LogField(reason.Rule));
            if (reason.Answer is { Length: > 0 })
                parts.Add(LogField(reason.AnswerType ?? "Answer") + ": " + LogField(reason.Answer));
            detail = string.Join("; ", parts);
            if (query.DashboardCheck)
                detail = "Dashboard check; " + detail;
        }
        return $"{LogTime(query.Time)} | DNS | Type: {QueryTypeName(query.Type)} | Name: {LogField(query.Domain)} | Client: {client} | Decision: {LogField(query.Decision)} | Source: {LogField(source)} | Details: {detail}";
    }

    private static string LogTime(DateTimeOffset time) => time.ToLocalTime().ToString(
        "yyyy-MM-dd HH:mm:ss.fff zzz", System.Globalization.CultureInfo.InvariantCulture);

    private static string LogField(string value) => value.Replace('|', '/').Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ');

    private static string QueryTypeName(ushort type) => type switch
    {
        1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT",
        28 => "AAAA", 33 => "SRV", 64 => "SVCB", 65 => "HTTPS", _ => $"TYPE{type}"
    };

    private long ExistingFileSize(string name)
    {
        var file = new FileInfo(Path.Combine(root, name));
        return file.Exists ? file.Length : 0;
    }

    private static long Size(string folder, string? excluded)
    {
        if (!Directory.Exists(folder))
            return 0;
        long bytes = 0;
        foreach (var file in new DirectoryInfo(folder).EnumerateFileSystemInfos())
        {
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0 ||
                string.Equals(file.FullName, excluded, StringComparison.OrdinalIgnoreCase))
                continue;
            bytes += file is FileInfo info ? info.Length : Size(file.FullName, excluded);
        }
        return bytes;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;
        stopping = true;
        queue.Writer.TryComplete();
        wake.Release();
        worker.GetAwaiter().GetResult();
        wake.Dispose();
    }
}
