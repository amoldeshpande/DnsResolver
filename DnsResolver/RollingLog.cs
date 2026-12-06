using System.Text.Json;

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
                    FormattableString.Invariant($"{category}-{now.UtcDateTime:yyyyMMddTHHmmssfffffff}-{Guid.NewGuid():N}.jsonl"));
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
        ? new DirectoryInfo(directory).EnumerateFiles(category + "-*.jsonl")
            .Where(static file => (file.Attributes & FileAttributes.ReparsePoint) == 0)
            .OrderByDescending(static file => file.Name, StringComparer.Ordinal).ToArray()
        : [];

    public void Purge(DateTime cutoff)
    {
        foreach (FileInfo file in Files())
            if (file.LastWriteTimeUtc < cutoff)
                file.Delete();
    }

    public static byte[] JsonLine<T>(T value, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> type)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(value, type);
        Array.Resize(ref json, json.Length + 1);
        json[^1] = (byte)'\n';
        return json;
    }
}
