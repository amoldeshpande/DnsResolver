using System.Threading.Channels;
using Microsoft.Data.Sqlite;

internal sealed class ResolverLogs : IDisposable
{
    internal sealed record Diagnostic(DateTimeOffset Time, TraceLevel Level, string Area, string Event, string Details);
    internal sealed record Event(DateTimeOffset Time, string Action, string Actor, string Outcome, string Detail,
        Guid? ChangeId, long Count);
    internal sealed record Disk(long Logs, long Configuration, long Statistics, long Binaries, double? AvailablePercent);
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
    private readonly Channel<Diagnostic> diagnostics = Channel.CreateBounded<Diagnostic>(new BoundedChannelOptions(DiagnosticQueueCapacity)
    {
        FullMode = BoundedChannelFullMode.Wait,
        SingleReader = true,
        SingleWriter = false
    });
    private readonly SemaphoreSlim wake = new(0);
    private readonly Task worker;
    private volatile bool stopping;
    private int disposed;
    private volatile bool queryEnabled;
    private long dropped;
    private long upstreamFailures;
    private long diagnosticDropped;
    private int retentionDays = 14;
    private int cleanupRequested = 1;
    private TraceLevels traceLevels = TraceLevels.Defaults;
    private Disk? disk;
    private string? writeError;
    private const int DiagnosticQueueCapacity = 4096;
    private const int DiagnosticBatchSize = 128;
    private const int DiagnosticTextLimit = 8192;
    private const int DiskUsageRefreshMinutes = 5;
    private const int LogCleanupIntervalDays = 1;
    public bool QueryEnabled { get => queryEnabled; set => queryEnabled = value; }
    public int RetentionDays
    {
        get => Volatile.Read(ref retentionDays);
        set
        {
            Volatile.Write(ref retentionDays, value);
            Interlocked.Exchange(ref cleanupRequested, 1);
            wake.Release();
        }
    }
    public long Dropped => Interlocked.Read(ref dropped);
    public long DiagnosticDropped => Interlocked.Read(ref diagnosticDropped);
    public Disk? DiskUsage => Volatile.Read(ref disk);
    public string? WriteError => Volatile.Read(ref writeError);
    public TraceLevels TraceLevels
    {
        get => Volatile.Read(ref traceLevels);
        set => Volatile.Write(ref traceLevels, value);
    }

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

    public void WriteTrace(TraceLevel level, string area, string eventName, string details)
    {
        if (!TraceLevels.Allows(area, level))
            return;

        var entry = new Diagnostic(DateTimeOffset.Now, level, Limit(area), Limit(eventName), Limit(details));
        if (!diagnostics.Writer.TryWrite(entry))
            Interlocked.Increment(ref diagnosticDropped);
        else if (diagnostics.Reader.Count == DiagnosticBatchSize)
            wake.Release();
    }

    public void Error(string action, string detail) => WriteTrace(TraceLevel.Error, "Administration", action, detail);

    private static string Limit(string value) => value.Length <= DiagnosticTextLimit
        ? value : value[..DiagnosticTextLimit] + "... (truncated)";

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
            audit.Write(RollingLog.TextLine(AuditLine(entry)), true).GetAwaiter().GetResult();
    }

    public FileInfo[] Files(string kind) => kind switch
    {
        "audit" => audit.Files(), "service" => service.Files(), "queries" => queries.Files(), _ => []
    };

    private async Task Work()
    {
        DateTime nextCleanup = DateTime.MinValue;
        DateTime nextDiskUsage = DateTime.MinValue;
        DateTime nextStatisticsFlush = DateTime.UtcNow.AddSeconds(30);
        do
        {
            await FlushQueries().ConfigureAwait(false);
            await FlushDiagnostics().ConfigureAwait(false);
            DateTime now = DateTime.UtcNow;
            if (now >= nextStatisticsFlush)
            {
                FlushStatistics(now);
                nextStatisticsFlush = now.AddSeconds(30);
            }
            if (Interlocked.Exchange(ref cleanupRequested, 0) != 0 || now >= nextCleanup)
            {
                PurgeExpiredLogs(now);
                nextCleanup = now.AddDays(LogCleanupIntervalDays);
            }
            if (now >= nextDiskUsage)
            {
                UpdateDiskUsage();
                nextDiskUsage = now.AddMinutes(DiskUsageRefreshMinutes);
            }
            if (!stopping && queue.Reader.Count < 256 && diagnostics.Reader.Count < DiagnosticBatchSize)
                await wake.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        while (!stopping || queue.Reader.Count != 0 || diagnostics.Reader.Count != 0);
        FlushStatistics(DateTime.UtcNow);
    }

    private void FlushStatistics(DateTime now)
    {
        try { Statistics.Flush(now); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SqliteException)
        {
            string detail = error is SqliteException sqlite
                ? $"SQLite error {sqlite.SqliteErrorCode} (extended {sqlite.SqliteExtendedErrorCode}): {sqlite.Message}"
                : error.Message;
            WriteTrace(TraceLevel.Error, "Storage", "Dashboard statistics write failed", detail);
            Volatile.Write(ref writeError, "Dashboard statistics could not be saved: " + detail);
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
            WriteTrace(TraceLevel.Error, "Storage", "DNS query log write failed", error.Message);
        }
    }

    private async Task FlushDiagnostics()
    {
        long failed = Interlocked.Exchange(ref upstreamFailures, 0);
        if (failed != 0)
            WriteTrace(TraceLevel.Error, "Upstream", "DNS exchange failures",
                $"{failed} upstream exchanges failed or returned SERVFAIL since the previous report.");

        using var buffer = new MemoryStream();
        int count = 0;
        while (count < DiagnosticBatchSize && diagnostics.Reader.TryRead(out Diagnostic? entry))
        {
            buffer.Write(RollingLog.TextLine(DiagnosticLine(entry)));
            count++;
        }

        long droppedCount = Interlocked.Exchange(ref diagnosticDropped, 0);
        if (droppedCount != 0)
            buffer.Write(RollingLog.TextLine(DiagnosticLine(new Diagnostic(DateTimeOffset.Now, TraceLevel.Warning,
                "Storage", "Diagnostic entries were dropped",
                $"The in-memory queue was full; {droppedCount} entries could not be queued."))));
        if (count == 0 && droppedCount == 0)
            return;

        try { await service.Write(buffer.ToArray(), false).ConfigureAwait(false); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            Interlocked.Add(ref diagnosticDropped, count + droppedCount);
            Volatile.Write(ref writeError, "The service log could not be written: " + error.Message);
        }
    }

    private void PurgeExpiredLogs(DateTime now)
    {
        DateTime cutoff = now.AddDays(-RetentionDays);
        int removed = audit.Purge(cutoff, ReportPurgeFailure) +
            service.Purge(cutoff, ReportPurgeFailure) + queries.Purge(cutoff, ReportPurgeFailure);
        WriteTrace(TraceLevel.Information, "Storage", "Expired log cleanup completed",
            $"Removed {removed} file(s) older than {RetentionDays} day(s).");
    }

    private void ReportPurgeFailure(string path, Exception error) =>
        WriteTrace(TraceLevel.Warning, "Storage", "Could not delete an expired log file",
            $"File: {path}; {error.GetType().Name}: {error.Message}");

    private void UpdateDiskUsage()
    {
        try
        {
            var drive = new DriveInfo(Path.GetPathRoot(root)!);
            long total = drive.TotalSize;
            double? availablePercent = total > 0 ? 100d * drive.AvailableFreeSpace / total : null;
            long existingLogs = ExistingFileSize("filter-list-error.log") + ExistingFileSize("startup-error.txt");
            long statisticsBytes = Size(Path.Combine(root, "statistics"), null);
            long logBytes = Size(directory, null) + existingLogs;
            long configBytes = Math.Max(0, Size(root, directory) - statisticsBytes - existingLogs);
            long binaries = string.Equals(Path.GetFullPath(AppContext.BaseDirectory).TrimEnd(Path.DirectorySeparatorChar),
                root.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase)
                ? 0 : Size(AppContext.BaseDirectory, root);
            Volatile.Write(ref disk, new Disk(logBytes, configBytes, statisticsBytes, binaries, availablePercent));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            WriteTrace(TraceLevel.Warning, "Storage", "Could not update disk usage", error.Message);
        }
    }

    private static string AuditLine(Event entry)
    {
        string level = entry.Outcome == "Error" ? "ERROR" : "AUDIT";
        string line = $"{LogTime(entry.Time)} | {level} | Action: {LogField(entry.Action)} | Who: {LogField(entry.Actor)} | Result: {LogField(entry.Outcome)} | Details: {LogField(entry.Detail.Length == 0 ? "-" : entry.Detail)}";
        if (entry.ChangeId is { } id)
            line += $" | Change ID: {id:D}";
        if (entry.Count > 1)
            line += $" | Count: {entry.Count}";
        return line;
    }

    private static string DiagnosticLine(Diagnostic entry)
    {
        string[] details = (entry.Details.Length == 0 ? "No additional details." : entry.Details)
            .Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        string firstLine = $"{LogTime(entry.Time)} [{entry.Level.ToString().ToUpperInvariant()}] {LogField(entry.Area)}: {LogField(entry.Event)}. {LogField(details[0])}";
        return firstLine + string.Concat(details.Skip(1).Select(static line => Environment.NewLine + "    " + LogField(line)));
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
        IEnumerable<FileSystemInfo> entries;
        try { entries = new DirectoryInfo(folder).EnumerateFileSystemInfos().ToArray(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new IOException($"Could not inspect '{folder}' while measuring application storage.", error);
        }
        foreach (var file in entries)
        {
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0 ||
                string.Equals(file.FullName, excluded, StringComparison.OrdinalIgnoreCase))
                continue;
            try { bytes += file is FileInfo info ? info.Length : Size(file.FullName, excluded); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                throw new IOException($"Could not measure '{file.FullName}'.", error);
            }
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
        Statistics.Dispose();
        wake.Dispose();
    }
}
