using System.Text;
using System.Text.Json.Serialization;

internal static class FilterLists
{
    internal sealed record StoredList(Guid Id, string Url, bool Allowlist, bool Enabled, DateTimeOffset? Updated,
        string? Error, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Rules,
        string? RulesFile, DateTimeOffset? LastAttempt);
    internal sealed record ListChange(string Action, Guid Id, string? Url, bool Allowlist);
    internal sealed record SafeBrowsingChange(string Action, Guid Id, string? Url);
    internal sealed record Row(Guid Id, string Url, bool Allowlist, bool Enabled, DateTimeOffset? Updated, string? Error);
    internal sealed record RefreshSchedule(int Hours);

    public static bool IsDue(StoredList entry, int hours, DateTimeOffset now) =>
        entry.Enabled && hours is >= 1 and <= 168 &&
        (entry.LastAttempt ?? entry.Updated ?? DateTimeOffset.MinValue) <= now.AddHours(-hours);

    public static Row[] Rows(StoredList[] entries) => entries.Select(static entry =>
        new Row(entry.Id, entry.Url, entry.Allowlist, entry.Enabled, entry.Updated, entry.Error)).ToArray();

    public static IEnumerable<DomainFilter.Input> Rules(StoredList[] entries, bool allowlist, string directory) => entries
        .Where(entry => entry.Enabled && entry.Allowlist == allowlist && entry.Updated is not null)
        .SelectMany(entry => Rules(entry, entry.Url, directory));

    public static IEnumerable<DomainFilter.Input> Rules(StoredList entry, string source, string directory) =>
        entry.Enabled && entry.Updated is not null
            ? File.ReadLines(PathFor(directory, entry.Id, entry.RulesFile)).Select(line => new DomainFilter.Input(line.TrimStart('\uFEFF'), source))
            : [];

    public static IEnumerable<string> Lines(string text)
    {
        using var reader = new StringReader(text);
        while (reader.ReadLine() is string line)
            yield return line.TrimStart('\uFEFF');
    }

    public static bool MigrateRules(StoredList[] entries, string directory)
    {
        bool changed = false;
        foreach (StoredList entry in entries)
        {
            string path = PathFor(directory, entry.Id, entry.RulesFile ?? entry.Id.ToString("N") + ".txt");
            if (entry.Rules is not null)
            {
                if (!File.Exists(path))
                {
                    string temporary = path + ".migration.tmp";
                    File.WriteAllText(temporary, entry.Rules, new UTF8Encoding(false));
                    File.Move(temporary, path, true);
                }
                int index = Array.IndexOf(entries, entry);
                entries[index] = entry with { Rules = null, RulesFile = Path.GetFileName(path) };
                changed = true;
            }
            else if (entry.Updated is not null && (entry.RulesFile is null || !File.Exists(path)))
                throw new IOException($"Filter list data is missing for {entry.Url}. Refresh this list to download it again.");
        }
        return changed;
    }

    public static StoredList Refresh(StoredList entry, HttpClient client, CancellationToken stop,
        string directory, out Exception? failure)
    {
        failure = null;
        string temporary = Path.Combine(directory, entry.Id.ToString("N") + ".download.tmp");
        string rulesFile = entry.Id.ToString("N") + "-" + Guid.NewGuid().ToString("N") + ".txt";
        string path = PathFor(directory, entry.Id, rulesFile);
        try
        {
            Download(entry.Url, client, stop, temporary);
            var filter = new DomainFilter(File.ReadLines(temporary), NamedClients.Empty);
            if (entry.Allowlist ? filter.RuleCount == filter.Rewrites.Count : filter.RuleCount == 0)
                throw new IOException("The download contained no supported rules.");
            File.Move(temporary, path);
            return entry with { Rules = null, RulesFile = rulesFile, Updated = DateTimeOffset.UtcNow, Error = null };
        }
        catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException)
        {
            failure = error;
            var message = new StringBuilder(error.Message);
            for (Exception? inner = error.InnerException; inner is not null; inner = inner.InnerException)
                message.Append(" | ").Append(inner.Message);
            return entry with { Error = stop.IsCancellationRequested ? "Refresh cancelled." : message.ToString() };
        }
        finally
        {
            if (File.Exists(temporary))
                try { File.Delete(temporary); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
        }
    }

    public static void Cleanup(string directory, StoredList[] lists, StoredList[] safeBrowsing)
    {
        try
        {
            var retained = lists.Concat(safeBrowsing).Where(static entry => entry.RulesFile is not null)
                .Select(static entry => entry.RulesFile!)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (string file in Directory.EnumerateFiles(directory))
            {
                string name = Path.GetFileName(file);
                if (name.EndsWith(".download.tmp", StringComparison.OrdinalIgnoreCase) ||
                    name.EndsWith(".migration.tmp", StringComparison.OrdinalIgnoreCase) ||
                    name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) && !retained.Contains(name))
                    File.Delete(file);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static string PathFor(string directory, Guid id, string? name)
    {
        string prefix = id.ToString("N");
        if (name is null || Path.GetFileName(name) != name || !name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
            !name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
            throw new IOException("Filter list data has an invalid file name.");
        return Path.Combine(directory, name);
    }

    private static void Download(string url, HttpClient client, CancellationToken stop, string path)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        using HttpResponseMessage response = client.Send(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        response.EnsureSuccessStatusCode();
        using Stream input = response.Content.ReadAsStream(timeout.Token);
        int capacity = response.Content.Headers.ContentLength is long length && length <= Array.MaxLength
            ? (int)length : 0;
        using var content = new MemoryStream(capacity);
        input.CopyToAsync(content, 16384, timeout.Token).GetAwaiter().GetResult();
        if (!content.TryGetBuffer(out ArraySegment<byte> bytes))
            throw new IOException("Could not access the downloaded filter list data.");
        using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        output.WriteAsync(bytes.AsMemory(0, checked((int)content.Length)), timeout.Token).GetAwaiter().GetResult();
    }
}
