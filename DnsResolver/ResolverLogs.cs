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
        audit = new RollingLog(directory, "audit");
        service = new RollingLog(directory, "service");
        queries = new RollingLog(directory, "queries");
        worker = Task.Run(Work);
    }

    public void RecordQuery(RecentQueries.Query query)
    {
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

    private void Audit(AuditActor actor, string action, string outcome, string detail, Guid id) =>
        audit.Write(RollingLog.JsonLine(new Event(DateTimeOffset.Now, action, actor.Name, outcome, detail, id, 1),
            LogJson.Default.Event), true).GetAwaiter().GetResult();

    public FileInfo[] Files(string kind) => kind switch
    {
        "audit" => audit.Files(), "service" => service.Files(), "queries" => queries.Files(), _ => []
    };

    private async Task Work()
    {
        DateTime nextMaintenance = DateTime.MinValue;
        do
        {
            await FlushQueries().ConfigureAwait(false);
            await FlushErrors().ConfigureAwait(false);
            DateTime now = DateTime.UtcNow;
            if (maintenanceReady && now >= nextMaintenance)
            {
                Maintain(now);
                nextMaintenance = now.AddMinutes(1);
            }
            if (!stopping && queue.Reader.Count < 256)
                await wake.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        while (!stopping || queue.Reader.Count != 0);
    }

    private async Task FlushQueries()
    {
        using var buffer = new MemoryStream();
        int count = 0;
        while (count < 256 && queue.Reader.TryRead(out var query))
        {
            buffer.Write(RollingLog.JsonLine(query, LogJson.Default.Query));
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
                await service.Write(RollingLog.JsonLine(entry, LogJson.Default.Event), false).ConfigureAwait(false);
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
            long logBytes = Size(directory, null) + existingLogs;
            long configBytes = Math.Max(0, Size(root, directory) - existingLogs);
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
