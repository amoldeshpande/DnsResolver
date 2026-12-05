using System.Text;

internal static class FilterLists
{
    internal sealed record StoredList(Guid Id, string Url, bool Allowlist, bool Enabled, DateTimeOffset? Updated,
        string? Error, string Rules, DateTimeOffset? LastAttempt);
    internal sealed record ListChange(string Action, Guid Id, string? Url, bool Allowlist);
    internal sealed record Row(Guid Id, string Url, bool Allowlist, bool Enabled, DateTimeOffset? Updated, string? Error);
    internal sealed record RefreshSchedule(int Hours);

    public const int MaxBytes = 32 * 1024 * 1024;

    public static bool IsDue(StoredList entry, int hours, DateTimeOffset now) =>
        entry.Enabled && hours is >= 1 and <= 168 &&
        (entry.LastAttempt ?? entry.Updated ?? DateTimeOffset.MinValue) <= now.AddHours(-hours);

    public static Row[] Rows(StoredList[] entries) => entries.Select(static entry =>
        new Row(entry.Id, entry.Url, entry.Allowlist, entry.Enabled, entry.Updated, entry.Error)).ToArray();

    public static IEnumerable<DomainFilter.Input> Rules(StoredList[] entries, bool allowlist) => entries
        .Where(entry => entry.Enabled && entry.Allowlist == allowlist && entry.Updated is not null)
        .SelectMany(static entry => Lines(entry.Rules).Select(line => new DomainFilter.Input(line, entry.Url)));

    public static IEnumerable<string> Lines(string text)
    {
        using var reader = new StringReader(text);
        while (reader.ReadLine() is string line)
            yield return line.TrimStart('\uFEFF');
    }

    public static StoredList Refresh(StoredList entry, StoredList[] entries, HttpClient client, CancellationToken stop,
        out Exception? failure)
    {
        failure = null;
        try
        {
            int remaining = MaxBytes - entries.Where(other => other.Id != entry.Id)
                .Sum(static other => Encoding.UTF8.GetByteCount(other.Rules));
            string rules = Download(entry.Url, remaining, client, stop);
            var filter = new DomainFilter(Lines(rules), NamedClients.Empty);
            if (entry.Allowlist ? filter.RuleCount == filter.Rewrites.Count : filter.RuleCount == 0)
                throw new IOException("The download contained no supported rules.");
            return entry with { Rules = rules, Updated = DateTimeOffset.UtcNow, Error = null };
        }
        catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException)
        {
            failure = error;
            var message = new StringBuilder(error.Message);
            for (Exception? inner = error.InnerException; inner is not null; inner = inner.InnerException)
                message.Append(" | ").Append(inner.Message);
            return entry with { Error = stop.IsCancellationRequested ? "Refresh cancelled." : message.ToString() };
        }
    }

    private static string Download(string url, int remaining, HttpClient client, CancellationToken stop)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        using HttpResponseMessage response = client.Send(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        response.EnsureSuccessStatusCode();
        using Stream input = response.Content.ReadAsStream(timeout.Token);
        using var output = new MemoryStream();
        byte[] buffer = new byte[16384];
        int length;
        while ((length = input.ReadAsync(buffer.AsMemory(), timeout.Token).AsTask().GetAwaiter().GetResult()) > 0)
        {
            if (length > remaining)
                throw new IOException("Combined filter lists exceed 32 MiB.");
            output.Write(buffer, 0, length);
            remaining -= length;
        }
        string rules = Encoding.UTF8.GetString(output.GetBuffer(), 0, (int)output.Length);
        if (Encoding.UTF8.GetByteCount(rules) > output.Length + remaining)
            throw new IOException("Combined filter lists exceed 32 MiB.");
        return rules;
    }
}
