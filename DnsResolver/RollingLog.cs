using System.Text;

internal sealed class RollingLog
{
    private const long RollBytes = 20_000_000;
    private readonly string directory;
    private readonly string category;
    private readonly SemaphoreSlim gate = new(1);
    private string? active;
    private DateOnly activeDay;

    public RollingLog(string directory, string category)
    {
        this.directory = directory;
        this.category = category;
    }

    public async Task Write(byte[] bytes, bool durable)
    {
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            Directory.CreateDirectory(directory);
            DateTimeOffset now = DateTimeOffset.Now;
            var day = DateOnly.FromDateTime(now.DateTime);
            if (active is null || day != activeDay || !File.Exists(active) || new FileInfo(active).Length + bytes.Length > RollBytes)
            {
                activeDay = day;
                active = Path.Combine(directory,
                    FormattableString.Invariant($"{category}-{now:yyyyMMdd-HHmmssfff}-{Guid.NewGuid():N}.log"));
            }

            string file = active;
            try
            {
                await using var stream = new FileStream(file, FileMode.Append, FileAccess.Write,
                    FileShare.Read | FileShare.Delete, 1, FileOptions.Asynchronous);
                await stream.WriteAsync(bytes).ConfigureAwait(false);
                if (durable)
                    stream.Flush(flushToDisk: true);
            }
            catch
            {
                active = null;
                throw;
            }
        }
        finally { gate.Release(); }
    }

    public FileInfo[] Files() => Directory.Exists(directory)
        ? new DirectoryInfo(directory).EnumerateFiles(category + "-*.log")
            .Where(static file => (file.Attributes & FileAttributes.ReparsePoint) == 0)
            .OrderByDescending(static file => file.LastWriteTimeUtc).ToArray()
        : [];

    public int Purge(DateTime cutoff, Action<string, Exception> reportFailure)
    {
        if (!Directory.Exists(directory))
            return 0;
        int removed = 0;
        foreach (string pattern in new[] { category + "-*.log", category + "-*.jsonl" })
        {
            IEnumerable<FileInfo> files;
            try { files = new DirectoryInfo(directory).EnumerateFiles(pattern).ToArray(); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                reportFailure(directory, error);
                continue;
            }
            foreach (FileInfo file in files)
            {
                if (file.LastWriteTimeUtc >= cutoff || (file.Attributes & FileAttributes.ReparsePoint) != 0)
                    continue;
                try { file.Delete(); removed++; }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                { reportFailure(file.FullName, error); }
            }
        }
        return removed;
    }

    public static byte[] TextLine(string line) => Encoding.UTF8.GetBytes(line + "\r\n");
}
