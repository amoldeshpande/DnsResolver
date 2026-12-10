using System.Globalization;
using System.Text;
using static Dashboard;

internal static class DashboardLogView
{
    public static string LowDiskAlert(ResolverLogs.Disk? usage) => usage?.AvailablePercent < 25
        ? """<p class="notice error" role="alert">Low disk space. The installation drive has less than 25% available.</p>"""
        : "";

    private static string DiskPanel(ResolverLogs.Disk? usage)
    {
        if (usage is null)
            return """<section class="panel"><h2>Disk space</h2><p>Disk usage is unavailable.</p></section>""";
        string available = usage.AvailablePercent is double percent
            ? $"{percent:F1}% free on the installation drive" : "Drive space unavailable";
        return $"""
            <section class="panel"><div class="section-head"><h2>Disk space</h2><span>{available}</span></div>
            <dl class="metrics">
              <div class="metric"><dt>Logs</dt><dd>{FormatBytes(usage.Logs)}</dd></div>
              <div class="metric"><dt>Configuration</dt><dd>{FormatBytes(usage.Configuration)}</dd></div>
              <div class="metric"><dt>Statistics</dt><dd>{FormatBytes(usage.Statistics)}</dd></div>
              <div class="metric"><dt>Binaries</dt><dd>{FormatBytes(usage.Binaries)}</dd></div>
            </dl></section>
            """;
    }

    public static string Render(ResolverLogs logs, LogFilter? filter)
    {
        string kind = filter?.Kind is "service" or "queries" ? filter.Kind : "audit";
        DateOnly? date = DateOnly.TryParseExact(filter?.Date, "yyyy-MM-dd", CultureInfo.InvariantCulture,
            DateTimeStyles.None, out DateOnly day) ? day : null;
        string dayValue = date?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "";
        string error = logs.WriteError is { } message ? $"""<p class="notice error" role="alert">{Escape(message)}</p>""" : "";
        TraceLevels levels = logs.TraceLevels;
        var body = new StringBuilder(DiskPanel(logs.DiskUsage));
        body.Append($"""
            <section class="panel"><h2>Diagnostic detail</h2>
            <p class="caption">Choose the minimum detail saved for each part of the resolver. Higher levels include more messages. Trace and Debug can create larger logs.</p>
            <form class="toolbar" method="post" action="/dashboard/logs/diagnostics">
            <label class="field">Default level{LevelSelect("default", levels.Default, false)}</label>
            <label class="field">DNS resolver{LevelSelect("resolver", levels.Resolver, true)}</label>
            <label class="field">Upstream servers{LevelSelect("upstream", levels.Upstream, true)}</label>
            <label class="field">Filtering{LevelSelect("filtering", levels.Filtering, true)}</label>
            <label class="field">Host metrics{LevelSelect("hostMetrics", levels.HostMetrics, true)}</label>
            <label class="field">Administration{LevelSelect("admin", levels.Admin, true)}</label>
            <label class="field">Storage{LevelSelect("storage", levels.Storage, true)}</label>
            <button>Save diagnostic levels</button></form>
            <p class="caption">{logs.DiagnosticDropped} diagnostic entries could not be queued since startup.</p>{error}</section>
            <section class="panel"><h2>DNS query logging</h2>
            <p class="caption">Writes in batches. {logs.Dropped} disk log entries missed since startup.</p>
            <form method="post" action="/dashboard/logs/query-logging">
            <button name="enabled" value="{(logs.QueryEnabled ? "0" : "1")}">{(logs.QueryEnabled ? "Turn off disk logging" : "Turn on disk logging")}</button></form>
            {error}</section>
            <section class="panel"><h2>Log retention</h2>
            <form class="toolbar" method="post" action="/dashboard/logs/retention">
            <label class="field">Keep logs for (days)<input name="days" type="number" min="1" max="365" value="{logs.RetentionDays}" required></label>
            <button>Save retention</button></form></section>
            <section class="panel"><h2>Dashboard statistics retention</h2>
            <p class="caption">Keeps aggregate counts by hour, client, domain, record type, and answer source. Individual DNS queries are not stored in these summaries.</p>
            <form class="toolbar" method="post" action="/dashboard/logs/statistics-retention">
            <label class="field">Keep statistics for (days)<input name="days" type="number" min="1" value="{logs.Statistics.RetentionDays}" required></label>
            <button>Save statistics retention</button></form></section>
            <section class="panel"><h2>Log entries</h2>
            <form class="toolbar" method="get" action="/dashboard/logs">
            <label class="field">Log<select name="kind">
            <option value="audit"{(kind == "audit" ? " selected" : "")}>Configuration changes</option>
            <option value="service"{(kind == "service" ? " selected" : "")}>Service diagnostics</option>
            <option value="queries"{(kind == "queries" ? " selected" : "")}>DNS queries on disk</option></select></label>
            <label class="field">Show entries from this date<input type="date" name="date" value="{dayValue}" aria-describedby="log-date-help"></label>
            <button>Show entries</button></form>
            <p id="log-date-help" class="caption">Dates use the Windows host's local time. Leave blank to see the latest entries across all dates.</p>
            <p class="caption section-note">Showing up to 200 matching entries. Files roll over at 20 MB and expire after {logs.RetentionDays} days.</p>
            """);
        FileInfo[] files = logs.Files(kind);
        body.Append("""<div class="scroll"><table><thead><tr><th>Local time</th><th>Action</th><th>Who or what</th><th>Result</th><th>Details</th></tr></thead><tbody>""");
        int remaining = 200;
        foreach (FileInfo file in files)
        {
            if (remaining == 0)
                break;
            if (date is not null && DateOnly.FromDateTime(file.LastWriteTime) < date)
                continue;
            try
            {
                using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                var recent = new Queue<string>();
                while (reader.ReadLine() is { } line)
                {
                    if (date is { } selected && !IsOnLocalDate(line, selected))
                        continue;
                    if (recent.Count == remaining)
                        recent.Dequeue();
                    recent.Enqueue(line);
                }
                foreach (string line in recent.Reverse())
                {
                    if (AppendRow(body, kind, line))
                        remaining--;
                }
            }
            catch (IOException) { }
        }
        if (remaining == 200)
            body.Append("""<tr><td colspan="5">No matching entries.</td></tr>""");
        body.Append("</tbody></table></div><details class=\"section-note\"><summary>Download retained log files</summary><ul>");
        foreach (FileInfo file in files)
            body.Append($"""<li><a href="/dashboard/logs/download?kind={kind}&amp;file={Escape(Uri.EscapeDataString(file.Name))}">{Escape(file.Name)}</a></li>""");
        body.Append("</ul></details></section>");
        return body.ToString();
    }

    private static bool IsOnLocalDate(string line, DateOnly date)
    {
        return (TryTimestamp(line, out DateTimeOffset time) || TryDiagnosticTimestamp(line, out time)) &&
            DateOnly.FromDateTime(time.LocalDateTime) == date;
    }

    private static bool AppendRow(StringBuilder body, string kind, string line)
    {
        if (kind == "service" && TryDiagnosticTimestamp(line, out DateTimeOffset diagnosticTime))
        {
            string sentence = line[(line.IndexOf(']') + 1)..].Trim();
            AppendCells(body, diagnosticTime, "Service message", "Resolver", sentence, "-");
            return true;
        }

        if (!TryTimestamp(line, out DateTimeOffset time))
            return false;
        string[] fields = line.Split(" | ", StringSplitOptions.None);
        if (kind == "queries")
        {
            if (fields.Length < 8 || fields[1] != "DNS")
                return false;
            string detail = $"Client: {FieldValue(fields[4])}; Source: {FieldValue(fields[6])}; {FieldValue(fields[7])}";
            AppendCells(body, time, $"DNS query ({FieldValue(fields[2])})", FieldValue(fields[3]),
                FieldValue(fields[5]), detail);
            return true;
        }

        if (kind == "service" && fields.Length >= 5 && Enum.TryParse(fields[1], true, out TraceLevel level))
        {
            AppendCells(body, time, level.ToString(), FieldValue(fields[2]), FieldValue(fields[3]), FieldValue(fields[4]));
            return true;
        }

        if (fields.Length < 6 || fields[1] is not ("AUDIT" or "ERROR"))
            return false;
        string eventDetail = FieldValue(fields[5]);
        foreach (string field in fields.Skip(6))
            eventDetail += $"; {field}";
        AppendCells(body, time, FieldValue(fields[2]), FieldValue(fields[3]), FieldValue(fields[4]), eventDetail);
        return true;
    }

    private static string FieldValue(string field)
    {
        int separator = field.IndexOf(": ", StringComparison.Ordinal);
        return separator < 0 ? field : field[(separator + 2)..];
    }

    private static string LevelSelect(string name, string? selected, bool allowInherit)
    {
        var options = new StringBuilder($"<select name=\"{name}\">");
        if (allowInherit)
            options.Append($"<option value=\"\"{(string.IsNullOrEmpty(selected) ? " selected" : "")}>Use default</option>");
        foreach (TraceLevel level in Enum.GetValues<TraceLevel>())
            options.Append($"<option value=\"{level}\"{(selected == level.ToString() ? " selected" : "")}>{level}</option>");
        return options.Append("</select>").ToString();
    }

    private static bool TryTimestamp(string line, out DateTimeOffset time)
    {
        time = default;
        int separator = line.IndexOf(" | ", StringComparison.Ordinal);
        return separator > 0 && DateTimeOffset.TryParseExact(line[..separator], "yyyy-MM-dd HH:mm:ss.fff zzz",
            CultureInfo.InvariantCulture, DateTimeStyles.None, out time);
    }

    private static bool TryDiagnosticTimestamp(string line, out DateTimeOffset time)
    {
        time = default;
        int separator = line.IndexOf(" [", StringComparison.Ordinal);
        return separator > 0 && DateTimeOffset.TryParseExact(line[..separator], "yyyy-MM-dd HH:mm:ss.fff zzz",
            CultureInfo.InvariantCulture, DateTimeStyles.None, out time);
    }

    private static void AppendCells(StringBuilder body, DateTimeOffset time, string action, string actor, string result, string detail) =>
        body.Append($"""<tr><td>{time.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz}</td><td>{Escape(action)}</td><td>{Escape(actor)}</td><td>{Escape(result)}</td><td>{Escape(detail)}</td></tr>""");

    private static string FormatBytes(long bytes) => bytes >= 1_000_000_000_000 ? $"{bytes / 1_000_000_000_000d:F2} TB" :
        bytes >= 1_000_000_000 ? $"{bytes / 1_000_000_000d:F2} GB" :
        bytes >= 1_000_000 ? $"{bytes / 1_000_000d:F1} MB" :
        bytes >= 1_000 ? $"{bytes / 1_000d:F1} kB" : $"{bytes} B";
}
