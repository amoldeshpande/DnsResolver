using System.Net;
using System.Text;
using System.Text.Encodings.Web;

internal static class Dashboard
{
    private static readonly (string Path, string Title)[] Pages =
        [("overview", "Overview"), ("queries", "Query log"), ("filtering", "Filtering"), ("clients", "Clients"), ("logs", "Logs"), ("settings", "Settings")];
    internal sealed record LogFilter(string Kind, string Date);
    private static readonly string[] Providers = ["Bing", "DuckDuckGo", "Ecosia", "Google", "Pixabay", "Yandex", "YouTube"];
    private static readonly string[] Days = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

    public static bool HasPage(string page) => Pages.Any(item => item.Path == page);
    public static string Escape(string? value) => HtmlEncoder.Default.Encode(value ?? "");

    public static string Login(bool setup, string? error)
    {
        string code = setup ? Field("Setup code from the Windows host", "code", "", "text", "required") : "";
        string title = setup ? "Set up administrator" : "Sign in";
        return Document(title, $"""
            <main class="auth"><h1>DNS Filter</h1><section class="panel"><h2>{title}</h2>
            {Notice(error, true)}
            <form method="post" action="/dashboard/sign-in">
            {code}<label class="field">Admin password<input name="password" type="password" required minlength="12" maxlength="256"
            autocomplete="{(setup ? "new-password" : "current-password")}"></label>
            <input type="hidden" name="initialize" value="{(setup ? "1" : "0")}">
            <button class="primary">{title}</button></form></section></main>
            """);
    }

    public static string Page(string page, ServiceState state, RecentQueries recent, string? notice, bool failed,
        DomainCheck.Result? check, DomainCheck.Request? request, string? editor, LogFilter? logFilter)
    {
        string title = Pages.First(item => item.Path == page).Title;
        var body = new StringBuilder();
        body.Append("""<div class="shell"><aside><p class="brand"><span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span>DNS Filter</p><nav aria-label="Main navigation">""");
        foreach ((string path, string label) in Pages)
            body.Append($"""<a href="/dashboard/{path}"{(path == page ? """ aria-current="page" """ : "")}>{label}</a>""");
        body.Append($"""
            </nav></aside><div class="content">
            <header class="top"><strong>DNS administration</strong>
              <form method="post" action="/dashboard/sign-out"><button>Sign out</button></form>
            </header><main><h1>{title}</h1>{Notice(notice, failed)}
            """);
        switch (page)
        {
            case "overview":
                body.Append(Overview(state, recent, check, request));
                break;
            case "queries":
                body.Append(Activity(page, state, recent));
                break;
            case "filtering":
                body.Append(Filtering(state));
                break;
            case "clients":
                body.Append(Clients(state.Settings.Clients ?? [], editor));
                body.Append(ConfigStatus(state.UpdateStatus));
                break;
            case "settings":
                body.Append(Settings(state.Settings, state.UpdateStatus));
                break;
            case "logs":
                body.Append(DashboardLogView.Render(state.Logs, logFilter));
                break;
        }
        body.Append("</main></div></div>");
        if (page is "overview" or "queries")
            body.Append("""
                <script>
                const activity = document.getElementById('activity');
                setInterval(async () => {
                  if (document.hidden || activity.contains(document.activeElement) || activity.querySelector('details[open]')) return;
                  try {
                    const reply = await fetch(activity.dataset.source);
                    if (!reply.ok || reply.redirected) return;
                    const html = await reply.text();
                    if (!activity.contains(document.activeElement) && !activity.querySelector('details[open]')) activity.innerHTML = html;
                  } catch { }
                }, 5000);
                </script>
                """);
        return Document(title, body.ToString());
    }

    private static string Document(string title, string body) => $"""
        <!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>{title} | DNS Filter</title><link rel="stylesheet" href="/dashboard.css"></head><body>{body}</body></html>
        """;

    private static string Overview(ServiceState state, RecentQueries recent, DomainCheck.Result? result,
        DomainCheck.Request? request)
    {
        var clients = new StringBuilder();
        foreach (ClientRegistration client in state.Settings.Clients ?? [])
            foreach (string address in client.Addresses)
                if (!address.Contains('/'))
                    clients.Append($"""<option value="{Escape(address)}" label="{Escape(client.Name)}"></option>""");
        ushort type = request?.Type ?? 1;
        string options = Options([("1", "A (IPv4)"), ("28", "AAAA (IPv6)"), ("5", "CNAME"), ("65", "HTTPS"),
            ("64", "SVCB"), ("15", "MX"), ("16", "TXT"), ("12", "PTR"), ("33", "SRV")], type.ToString());
        return $"""
            <div class="overview-layout"><section class="panel domain-check">
            <h2>Check a domain</h2>
            <form class="toolbar" method="post" action="/dashboard/overview/check">
              {Field("Domain", "domain", request?.Domain, "text", """required placeholder="example.com" """)}
              {Field("Client IP (optional)", "client", request?.Client, "text", """list="check-clients" placeholder="This device" """)}
              <datalist id="check-clients">{clients}</datalist>
              <label class="field">Record type<select name="type">{options}</select></label>
              <button class="primary">Check domain</button>
            </form>
            {(result is null ? "" : CheckResult(result))}
            </section>
            {Activity("overview", state, recent)}</div>
            """;
    }

    private static string CheckResult(DomainCheck.Result result)
    {
        string code = result.ResponseCode switch
        {
            0 => "NOERROR", 1 => "FORMERR", 2 => "SERVFAIL", 3 => "NXDOMAIN", 4 => "NOTIMP", 5 => "REFUSED",
            _ => result.ResponseCode.ToString()
        };
        return $"""
            <div class="details-box section-note"><strong>{Escape(result.Query.Decision)} &middot; {code}
            &middot; {result.Answers} answer(s)</strong><br>{Escape(result.Query.Domain)} &middot; {Escape(Client(result.Query))}
            {Reason(result.Query.Reason)}</div>
            """;
    }

    private static string Activity(string page, ServiceState state, RecentQueries recent) =>
        $"""<div id="activity" data-source="/dashboard/{page}/activity">{ActivityContent(page, state, recent)}</div>""";

    public static string ActivityContent(string page, ServiceState state, RecentQueries recent)
    {
        RecentQueries.Query[] entries = recent.Read();
        var body = new StringBuilder();
        if (page == "overview")
        {
            int seconds = state.Resolver.FilteringPauseSeconds;
            FilterLists.Row[] lists = state.Lists;
            FilterLists.Row[] safeBrowsing = state.SafeBrowsing;
            int enabledLists = lists.Count(static list => list.Enabled) + safeBrowsing.Count(static list => list.Enabled);
            DateTimeOffset? refreshed = lists.Where(static list => list.Enabled).Max(list => list.Updated);
            foreach (FilterLists.Row list in safeBrowsing.Where(static list => list.Enabled))
                if (list.Updated is { } safeUpdated && (refreshed is null || safeUpdated > refreshed.Value))
                    refreshed = safeUpdated;
            string latest = refreshed is { } time ? Time(time) : "No successful refresh";
            body.Append($"""
                <div class="overview-status">
                {DashboardLogView.LowDiskAlert(state.Logs.DiskUsage)}
                <div class="status section-note"><div><h2>{(seconds > 0 ? $"Filtering paused ({seconds} s remaining)" : "Filtering active")}</h2>
                <p class="muted">{enabledLists} enabled subscriptions &middot; {latest}</p></div>
                <form method="post" action="/dashboard/overview/pause">
                {Hidden("seconds", seconds > 0 ? "0" : "300")}<button>{(seconds > 0 ? "Resume filtering" : "Pause for 5 minutes")}</button>
                </form></div></div>
                """);
            body.Append(Metrics(entries.Where(static query => !query.DashboardCheck).ToArray()));
        }
        body.Append("""<section class="panel query-table"><div class="section-head">""");
        body.Append(page == "overview"
            ? """<h2>Recent queries</h2><a href="/dashboard/queries">Open query log &rarr;</a>"""
            : $"""<h2>Retained queries</h2><span class="caption">{entries.Length} entries &middot; {recent.Dropped} dropped</span>""");
        body.Append("""
            </div><div class="scroll"><table><thead><tr>
            <th scope="col">Time</th><th scope="col">Domain</th><th scope="col">Client</th><th scope="col">Decision</th>
            </tr></thead><tbody>
            """);
        foreach (RecentQueries.Query query in entries.Take(page == "overview" ? 8 : 1000))
        {
            string decision = Escape(query.Decision);
            if (query.Reason is not null)
                decision = $"""<details><summary>{decision}</summary><div class="details-box">{Reason(query.Reason)}</div></details>""";
            string source = query.DashboardCheck ? """ <span class="tag">Dashboard check</span>""" : "";
            body.Append($"""<tr><td>{Time(query.Time)}</td><td><span class="mono">{Escape(query.Domain)}</span>{source}</td><td>{Escape(Client(query))}</td><td class="details-cell">{decision}</td></tr>""");
        }
        if (entries.Length == 0)
            body.Append("""<tr><td colspan="4" class="muted">No queries recorded yet.</td></tr>""");
        body.Append("</tbody></table></div></section>");
        return body.ToString();
    }

    private static string Metrics(RecentQueries.Query[] entries)
    {
        var body = new StringBuilder();
        int blocked = entries.Count(IsBlocked);
        int clients = entries.Select(static query => query.Client).Distinct(StringComparer.Ordinal).Count();
        double ratio = entries.Length == 0 ? 0 : (double)blocked / entries.Length;
        body.Append($"""
            <dl class="metrics" aria-label="Retained DNS activity">
            <div class="metric"><dt>Recorded queries</dt><dd>{entries.Length:N0}</dd></div>
            <div class="metric"><dt>Blocked</dt><dd>{blocked:N0}</dd></div>
            <div class="metric"><dt>Blocked share</dt><dd>{ratio:P1}</dd></div>
            <div class="metric"><dt>Active clients</dt><dd>{clients:N0}</dd></div></dl>
            <section class="panel activity-chart"><div class="section-head"><h2>DNS activity</h2>
            <span class="caption">Retained queries in the last hour</span></div><div class="chart" role="group" aria-label="DNS queries in five-minute intervals">
            """);
        DateTimeOffset end = DateTimeOffset.UtcNow;
        DateTimeOffset start = end.AddHours(-1);
        var total = new int[12];
        var blocks = new int[12];
        foreach (RecentQueries.Query query in entries)
        {
            double elapsed = (query.Time - start).TotalMinutes;
            if (elapsed is < 0 or >= 60)
                continue;
            int slot = (int)elapsed / 5;
            total[slot]++;
            if (IsBlocked(query))
                blocks[slot]++;
        }
        int max = Math.Max(1, total.Max());
        for (int index = 0; index < total.Length; index++)
        {
            int height = 100 * total[index] / max;
            int share = total[index] == 0 ? 0 : 100 * blocks[index] / total[index];
            string label = $"{Time(start.AddMinutes(5 * index))}: {total[index]} queries, {blocks[index]} blocked";
            body.Append($"""<div class="bar" role="img" aria-label="{label}" title="{label}" style="--value:{height}%;--blocked:{share}%"><b></b></div>""");
        }
        body.Append($"""
            </div><div class="chart-axis"><span>{Time(start)}</span><span>{Time(end)}</span></div>
            <div class="legend"><span>Other queries</span><span>Blocked</span></div></section>
            """);
        return body.ToString();
    }

    private static bool IsBlocked(RecentQueries.Query query) => query.Decision.StartsWith("Blocked", StringComparison.Ordinal);
    private static string Time(DateTimeOffset value) => value.ToLocalTime().ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
    private static string Client(RecentQueries.Query query) =>
        query.ClientName is { } name ? $"{name} ({query.Client})" : query.Client;

    private static string Reason(QueryReason? reason) => reason is null ? "" : $"""
        <div><strong>{Escape(reason.Source)}</strong></div>
        {(reason.Rule is null ? "" : $"<div><code>{Escape(reason.Rule)}</code></div>")}
        {(reason.Answer is null ? "" : $"<div>{Escape(reason.AnswerType)} <code>{Escape(reason.Answer)}</code></div>")}
        """;

    private static string Filtering(ServiceState state)
    {
        var body = new StringBuilder();
        string disabled = state.ListsBusy ? " disabled" : "";
        FilterLists.Row[] safeBrowsing = state.SafeBrowsing;
        body.Append($"""
            <section class="panel"><div class="section-head"><h2>Safe Browsing</h2><a href="/dashboard/filtering/log">View refresh log</a></div>
            <p>These blocklists target malicious and phishing domains. Downloaded rules are checked locally.
            They are separate from the ad and tracker lists. The default subscription is the
            <a href="{ServiceState.SafeBrowsingUrl}">HaGeZi TIF medium list</a>.</p>
            <form class="toolbar" method="post" action="/dashboard/filtering/safe-browsing">
              {Hidden("operation", "add")}{Field("HTTPS Safe Browsing list URL", "url", "", "url", "required")}
              <button class="primary"{disabled}>Add and enable</button>
            </form>
            <div class="scroll section-note"><table><thead><tr><th scope="col">List URL</th><th scope="col">Status</th>
            <th scope="col">Last successful update</th><th scope="col">Actions</th></tr></thead><tbody>
            """);
        if (safeBrowsing.Length == 0)
            body.Append("""<tr><td colspan="4" class="muted">No Safe Browsing lists configured.</td></tr>""");
        foreach (FilterLists.Row list in safeBrowsing)
        {
            string status = !list.Enabled ? "Disabled" : list.Updated is not null ? "Enabled" :
                list.Error is null ? "Downloading rules" : "Download failed";
            string updated = list.Updated is { } time
                ? Escape(time.ToLocalTime().ToString("yyyy-MM-dd HH:mm")) : "Never";
            string error = list.Error is null ? "" : $"""
                <div class="bad">Refresh failed</div>
                <div class="caption">{(list.Enabled && list.Updated is not null ? "Using the last good copy. " : "")}{Escape(list.Error)}</div>
                """;
            body.Append($"""
                <tr><td class="mono">{Escape(list.Url)}</td><td>{status}{error}</td><td>{updated}</td><td>
                <form class="actions" method="post" action="/dashboard/filtering/safe-browsing">{Hidden("id", list.Id.ToString())}
                  <button name="operation" value="refresh"{disabled}>Refresh</button>
                  <button name="operation" value="{(list.Enabled ? "disable" : "enable")}"{disabled}>{(list.Enabled ? "Disable" : "Enable")}</button>
                  <details><summary>Remove</summary><button name="operation" value="remove"{disabled}>Confirm remove</button></details>
                </form></td></tr>
                """);
        }
        body.Append("</tbody></table></div></section>");
        body.Append($"""
            <section class="panel"><div class="section-head"><h2>Filter lists</h2><a href="/dashboard/filtering/log">View refresh log</a></div>
            {Notice(state.ListsBusy ? "Updating filter lists. Reload this page to see the result." : state.ListError, state.ListError is not null)}
            <form class="toolbar" method="post" action="/dashboard/filtering/list">
              {Hidden("operation", "add")}{Field("HTTPS list URL", "url", "", "url", "required")}
              <label class="field">List type<select name="kind"><option value="block">Blocklist</option><option value="allow">Allowlist</option></select></label>
              <button class="primary"{disabled}>Add list</button>
            </form>
            <div class="scroll section-note"><table><thead><tr><th scope="col">List URL</th><th scope="col">Type</th>
            <th scope="col">Status</th><th scope="col">Last successful update</th><th scope="col">Actions</th></tr></thead><tbody>
            """);
        FilterLists.Row[] lists = state.Lists;
        if (lists.Length == 0)
            body.Append("""<tr><td colspan="5" class="muted">No filter lists configured.</td></tr>""");
        foreach (FilterLists.Row list in lists)
        {
            string status = !list.Enabled ? "Disabled" : list.Updated is null ? "No downloaded rules" : "Enabled";
            string updated = list.Updated is { } time ? Escape(time.ToLocalTime().ToString("yyyy-MM-dd HH:mm")) : "Never";
            string error = list.Error is null ? "" : $"""
                <div class="bad">Refresh failed</div>
                <div class="caption">{(list.Enabled && list.Updated is not null ? "Using the last good copy. " : "")}{Escape(list.Error)}</div>
                """;
            body.Append($"""
                <tr><td class="mono">{Escape(list.Url)}</td><td>{(list.Allowlist ? "Allowlist" : "Blocklist")}</td>
                <td>{status}{error}</td><td>{updated}</td><td>
                <form class="actions" method="post" action="/dashboard/filtering/list">{Hidden("id", list.Id.ToString())}
                  <button name="operation" value="refresh"{disabled}>Refresh</button>
                  <button name="operation" value="{(list.Enabled ? "disable" : "enable")}"{disabled}>{(list.Enabled ? "Disable" : "Enable")}</button>
                  <details><summary>Remove</summary><button name="operation" value="remove"{disabled}>Confirm remove</button></details>
                </form></td></tr>
                """);
        }
        body.Append($"""
            </tbody></table></div>
            <form class="toolbar section-note" method="post" action="/dashboard/filtering/schedule">
              {Field("Auto-refresh interval in hours (0 turns it off)", "hours", state.ListRefreshHours.ToString(), "number", """min="0" max="168" required""")}
              <p class="caption">This interval applies to Safe Browsing and the other filter subscriptions.</p>
              <button>Save interval</button></form></section>
            <section class="panel"><h2>DNS rewrites</h2>
            <details class="section-note"><summary>Add rewrite</summary>{RewriteForm(null)}</details>
            <div class="scroll section-note"><table><thead><tr><th scope="col">Hostname</th><th scope="col">Destination</th>
            <th scope="col">Actions</th></tr></thead><tbody>
            """);
        LocalRewrites.Entry[] rewrites = state.Rewrites;
        if (rewrites.Length == 0)
            body.Append("""<tr><td colspan="3" class="muted">No DNS rewrites configured.</td></tr>""");
        foreach (LocalRewrites.Entry rewrite in rewrites)
            body.Append($"""
                <tr><td class="mono">{Escape(rewrite.Hostname)}</td><td class="mono">{Escape(rewrite.Destination)}</td>
                <td><details><summary>Edit or delete</summary>{RewriteForm(rewrite)}</details></td></tr>
                """);
        body.Append($"""
            </tbody></table></div></section>
            <section class="panel"><h2>Custom rules</h2>{ConfigStatus(state.UpdateStatus)}
            <form method="post" action="/dashboard/filtering/rules">
              <label class="field">Rules<textarea name="rules">{Escape(state.Settings.CustomRules)}</textarea></label>
              <button class="primary">Save custom rules</button>
            </form></section>
            """);
        return body.ToString();
    }

    public static string Log(string text) => Document("Filter list refresh log", $"""
        <main class="content"><p><a href="/dashboard/filtering">&larr; Filtering</a></p>
        <h1>Latest filter list refresh failure</h1><section class="panel">
        <pre>{Escape(text.Length == 0 ? "No refresh failures recorded." : text)}</pre></section></main>
        """);

    private static string RewriteForm(LocalRewrites.Entry? rewrite) => $"""
        <form class="toolbar" method="post" action="/dashboard/filtering/rewrite">
        {Hidden("previous-host", rewrite?.Hostname ?? "")}{Hidden("previous-destination", rewrite?.Destination ?? "")}
        {Field("Hostname or wildcard", "hostname", rewrite?.Hostname, "text", """required placeholder="*.home.arpa" """)}
        {Field("Destination", "destination", rewrite?.Destination, "text", "required")}
        <button class="primary" name="operation" value="save">Save rewrite</button>
        {(rewrite is null ? "" : """<button name="operation" value="delete" formnovalidate>Delete</button>""")}
        </form>
        """;

    private static string Clients(ClientRegistration[] clients, string? editor)
    {
        if (editor is not null)
        {
            ClientRegistration? selected = clients.FirstOrDefault(item => item.Name == editor);
            if (editor.Length != 0 && selected is null)
                return Notice("This client no longer exists.", true);
            return $"""
                <section class="panel"><h2>{(selected is null ? "Add client" : "Edit " + Escape(selected.Name))}</h2>
                <form method="post" action="/dashboard/clients/save">
                {Hidden("previous-name", selected?.Name ?? "")}
                {Field("Client name", "name", selected?.Name, "text", "required")}
                {Field("IP addresses or CIDR ranges, separated by commas", "addresses", string.Join(", ", selected?.Addresses ?? []), "text", "required")}
                <details><summary>Tags</summary>{Choices("tag", ClientTags.Supported, selected?.Tags ?? [])}</details>
                <label class="field">DNS filter rules<select name="rules-mode">{Options([("inherit", "Use network settings"), ("bypass", "Bypass rules and rewrites")], selected?.BypassFilterRules == true ? "bypass" : "inherit")}</select></label>
                <label class="field">Safe Search<select name="safe-mode">{Options([("inherit", "Use network settings"), ("custom", "Use providers selected below")], selected?.SafeSearchProviders is null ? "inherit" : "custom")}</select></label>
                {Choices("provider", Providers, selected?.SafeSearchProviders ?? [])}
                <label class="field">Service blocking<select name="service-mode">{Options([("inherit", "Use network settings"), ("custom", "Use services selected below"), ("off", "Off")], selected is null || selected.UseGlobalServices ? "inherit" : selected.ServicePolicy is null ? "off" : "custom")}</select></label>
                {ServiceEditor(selected?.ServicePolicy)}
                <div class="actions section-note"><button class="primary" name="operation" value="save">Save client</button><a href="/dashboard/clients">Cancel</a>
                {(selected is null ? "" : """<button name="operation" value="remove" formnovalidate>Remove client</button>""")}</div>
                </form></section>
                """;
        }

        var output = new StringBuilder("""
            <section class="panel"><div class="section-head"><h2>Named clients</h2><a class="button primary" href="/dashboard/clients?edit=">Add client</a></div>
            <div class="scroll"><table><thead><tr><th scope="col">Client</th><th scope="col">IP or CIDR</th>
            <th scope="col">DNS filter rules</th><th scope="col">Service blocking</th><th scope="col">Safe Search</th><th scope="col">Actions</th></tr></thead><tbody>
            """);
        foreach (ClientRegistration client in clients)
            output.Append($"""
                <tr><td>{Escape(client.Name)}</td><td class="mono">{Escape(string.Join(", ", client.Addresses))}</td>
                <td>{(client.BypassFilterRules ? "Bypass" : "Network settings")}</td>
                <td>{(client.UseGlobalServices ? "Network settings" : client.ServicePolicy is null ? "Off" : "Custom")}</td>
                <td>{(client.SafeSearchProviders is null ? "Network settings" : client.SafeSearchProviders.Length == 0 ? "Off" : Escape(string.Join(", ", client.SafeSearchProviders)))}</td>
                <td><a href="/dashboard/clients?edit={Escape(Uri.EscapeDataString(client.Name))}">Edit</a></td></tr>
                """);
        if (clients.Length == 0)
            output.Append("""<tr><td colspan="6" class="muted">No named clients configured.</td></tr>""");
        output.Append("</tbody></table></div></section>");
        return output.ToString();
    }

    private static string Settings(ServiceState.Edit edit, ServiceState.Status status)
    {
        var blocking = edit.Blocking ?? BlockingResponse.DefaultSettings;
        return $"""
            <form method="post" action="/dashboard/settings/save">
            <section class="panel"><h2>DNS resolver</h2>
            {Field("Primary DNS upstream", "upstream", edit.Upstream, "text", "required")}
            <p class="caption">Use an IP and port for plain DNS, such as 1.1.1.1:53, or tls://server-name for DNS-over-TLS. TLS uses port 853 unless you specify another port. The name is resolved when saved; the certificate is checked against it on connection.</p>
            <label class="field">Fallback DNS upstreams, one per line
              <textarea name="fallbackUpstreams" rows="3">{Escape(string.Join(Environment.NewLine, edit.FallbackUpstreams ?? []))}</textarea>
              <small>Use the same formats as the primary upstream. Fallbacks are tried in the order listed.</small></label>
            <label class="field">Blocking response<select name="mode">{Options([("nxdomain", "NXDOMAIN"), ("refused", "REFUSED"),
                ("null_ip", "Zero IP address"), ("custom_ip", "Custom IP address"), ("default", "Use hosts-file addresses")], blocking.Mode)}</select></label>
            <div class="form-grid">{Field("Custom IPv4 address", "ipv4", blocking.Ipv4, "text", "")}
                {Field("Custom IPv6 address", "ipv6", blocking.Ipv6, "text", "")}</div>
            {Field("Blocked response and rewrite TTL (seconds)", "ttl", blocking.Ttl.ToString(), "number", """min="0" max="4294967295" required""")}
            <label class="field"><span><input type="checkbox" name="disableIpv6" value="true"{(edit.DisableIpv6 ? " checked" : "")}>
            Disable IPv6 DNS answers</span><small>AAAA queries return no addresses. IPv6 hints are removed from HTTPS and SVCB answers.</small></label></section>
            <section class="panel"><h2>Network defaults</h2>{ServiceEditor(edit.GlobalServicePolicy)}
            <fieldset class="section-note"><legend>Safe Search</legend>{Choices("provider", Providers, edit.SafeSearchProviders ?? [])}</fieldset>
            {ConfigStatus(status)}<button class="primary">Save network settings</button></section></form>
            """;
    }

    private static string ServiceEditor(ServicePolicy? policy)
    {
        var output = new StringBuilder("<details class=\"section-note\"><summary>Blocked services and schedule</summary>");
        output.Append(Choices("service", ServiceCatalog.Supported, policy?.Services ?? []));
        output.Append(Field("Time zone", "timezone", policy?.TimeZone ?? "UTC", "text", ""));
        output.Append("""<p class="caption">Enter pause hours as HH:MM-HH:MM. Blank days block all day. Use 24:00 for end of day.</p><div class="form-grid">""");
        for (int day = 0; day < Days.Length; day++)
        {
            ServicePause? pause = policy?.Pauses.FirstOrDefault(item => item.Day == day);
            string value = pause is null ? "" : $"{pause.Start / 60:00}:{pause.Start % 60:00}-{pause.End / 60:00}:{pause.End % 60:00}";
            output.Append(Field(Days[day], $"pause-{day}", value, "text", """placeholder="09:00-17:00" """));
        }
        output.Append("</div></details>");
        return output.ToString();
    }

    private static string Choices(string field, string[] options, string[] selected)
    {
        var output = new StringBuilder("""<div class="choice-grid">""");
        foreach (string option in options)
            output.Append($"""<label><input type="checkbox" name="{field}" value="{Escape(option)}"{(selected.Contains(option) ? " checked" : "")}>{Escape(option)}</label>""");
        output.Append("</div>");
        return output.ToString();
    }

    private static string Options((string Value, string Label)[] options, string selected) =>
        string.Concat(options.Select(option =>
            $"""<option value="{Escape(option.Value)}"{(option.Value == selected ? " selected" : "")}>{Escape(option.Label)}</option>"""));

    private static string Field(string label, string name, string? value, string type, string attributes) =>
        $"""<label class="field">{label}<input name="{name}" type="{type}" value="{Escape(value)}" {attributes}></label>""";

    private static string Hidden(string name, string value) => $"""<input type="hidden" name="{name}" value="{Escape(value)}">""";
    private static string Notice(string? message, bool error) => string.IsNullOrEmpty(message) ? "" :
        $"""<p class="notice{(error ? " error" : "")}" role="{(error ? "alert" : "status")}">{Escape(message)}</p>""";
    private static string ConfigStatus(ServiceState.Status status) =>
        $"""<p class="caption section-note">{Escape(status.Message)} &middot; {status.Rules} active rules &middot; {status.Unsupported} unsupported lines</p>""";
}
