using System.Net;
using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;

internal static class Dashboard
{
    private static readonly (string Path, string Title)[] Pages =
        [("overview", "Overview"), ("queries", "Query log"), ("filtering", "Filtering"), ("clients", "Clients"), ("logs", "Logs"), ("settings", "Settings")];
    internal sealed record LogFilter(string Kind, string Date);
    internal sealed record QueryFilter(string Search, string Client, string Type, string Decision, string Source,
        string From, string To, int Page, int PageSize);
    private static readonly string[] Providers = ["Bing", "DuckDuckGo", "Ecosia", "Google", "Pixabay", "Yandex", "YouTube"];
    private static readonly string[] Days = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
    private static readonly (string Value, string Label)[] QueryTypes =
        [("", "All types"), ("1", "A"), ("28", "AAAA"), ("5", "CNAME"), ("12", "PTR"),
         ("15", "MX"), ("16", "TXT"), ("33", "SRV"), ("64", "SVCB"), ("65", "HTTPS")];

    public static bool HasPage(string page) => Pages.Any(item => item.Path == page);
    public static string Escape(string? value) => HtmlEncoder.Default.Encode(value ?? "");

    private static string PageDescription(string page) => page switch
    {
        "overview" => "See the resolver's current activity, check how a domain is answered, and review recent DNS requests.",
        "queries" => "Search recent DNS requests and see whether each was answered, blocked, rewritten, or served from cache. This short history is separate from query files saved on the Logs page.",
        "filtering" => "Manage downloaded block and allow lists, local DNS rewrites, and rules you enter yourself.",
        "clients" => "Clients are devices sending DNS requests. A named client assigns a readable label to one or more IP addresses or ranges. The label appears in query history and can target custom filter rules. An optional DNS hostname creates a local A or AAAA record. Settings can inherit network defaults or be customized.",
        "logs" => "Choose what the resolver saves, how long it keeps it, and view its log files. DNS query files contain individual requests; dashboard statistics are hourly totals.",
        "settings" => "Set the upstream DNS servers and default resolver behavior. Network defaults apply unless a named client has its own setting.",
        _ => ""
    };

    public static string Login(bool setup, string? error)
    {
        string code = setup ? Field("Setup code from the Windows host", "code", "", "text", "required") : "";
        string title = setup ? "Set up administrator" : "Sign in";
        return Document(title, $"""
            <main class="auth"><h1>DNS Filter</h1><section class="panel"><h2>{title}</h2>
            <p class="page-description">{(setup ? "Create the administrator password used to sign in to this dashboard." : "Sign in to view DNS activity and manage the resolver.")}</p>
            {Notice(error, true)}
            <form method="post" action="/dashboard/sign-in">
            {code}<label class="field">Admin password<input name="password" type="password" required minlength="12" maxlength="256"
            autocomplete="{(setup ? "new-password" : "current-password")}"></label>
            <input type="hidden" name="initialize" value="{(setup ? "1" : "0")}">
            <button class="primary">{title}</button></form></section></main>
            """);
    }

    public static string Page(string page, ServiceState state, RecentQueries recent, string? notice, bool failed,
        DomainCheck.Result? check, DomainCheck.Request? request, string? editor, LogFilter? logFilter,
        QueryFilter? queryFilter, HostPerformance.Snapshot? hostMetrics)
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
            </header><main><div class="page-heading"><h1>{title}</h1>
            {(page is "overview" or "queries" ? """<div class="refresh-tools"><span id="refresh-status"></span><button type="button" id="refresh-now">Refresh now (auto-refresh in 1 minute)</button></div>""" : "")}
            </div><p class="page-description">{PageDescription(page)}</p>{Notice(notice, failed)}
            """);
        switch (page)
        {
            case "overview":
                body.Append(Overview(state, recent, check, request, hostMetrics));
                break;
            case "queries":
                body.Append(Activity(page, state, recent, queryFilter, hostMetrics));
                break;
            case "filtering":
                body.Append(Filtering(state));
                break;
            case "clients":
                body.Append(Clients(state.Settings.Clients ?? [], editor));
                body.Append(ConfigStatus(state.UpdateStatus));
                break;
            case "settings":
                body.Append(Settings(state.Settings, state.UpdateStatus, state.ExcludedLogDomains));
                break;
            case "logs":
                body.Append(DashboardLogView.Render(state.Logs, logFilter));
                break;
        }
        body.Append("</main></div></div>");
        if (page is "overview" or "queries")
            body.Append("""
                <form id="query-context-menu" class="query-context-menu" method="post" action="/dashboard/queries/rule" role="menu" hidden>
                  <input type="hidden" name="domain"><input type="hidden" name="client"><input type="hidden" name="clientName"><input type="hidden" name="effect">
                  <button role="menuitem" type="submit" name="scope" value="global" data-rule-scope="global"></button>
                  <button role="menuitem" type="submit" name="scope" value="client" data-rule-scope="client"></button>
                  <p class="caption" data-rule-unavailable tabindex="-1" hidden></p>
                  <p class="caption" data-client-rule-unavailable hidden></p>
                </form>
                """);
        if (page is "overview" or "queries")
            body.Append("""
                <script>
                (() => {
                  const activity = document.getElementById('activity');
                  const refreshButton = document.getElementById('refresh-now');
                  const refreshStatus = document.getElementById('refresh-status');
                  const contextMenu = document.getElementById('query-context-menu');
                  const domainInput = contextMenu.querySelector('[name="domain"]');
                  const clientInput = contextMenu.querySelector('[name="client"]');
                  const clientNameInput = contextMenu.querySelector('[name="clientName"]');
                  const effectInput = contextMenu.querySelector('[name="effect"]');
                  const globalButton = contextMenu.querySelector('[data-rule-scope="global"]');
                  const clientButton = contextMenu.querySelector('[data-rule-scope="client"]');
                  const unavailable = contextMenu.querySelector('[data-rule-unavailable]');
                  const clientUnavailable = contextMenu.querySelector('[data-client-rule-unavailable]');
                  const refreshIntervalSeconds = 60;
                  let secondsRemaining = refreshIntervalSeconds;
                  let refreshing = false;
                  let contextTarget = null;

                  function paused() {
                    return document.hidden || activity.contains(document.activeElement) ||
                      activity.querySelector('details[open]') || !contextMenu.hidden;
                  }

                  function updateButton() {
                    refreshButton.textContent = paused()
                      ? 'Refresh now (auto-refresh paused while editing)'
                      : `Refresh now (auto-refresh in ${secondsRemaining} seconds)`;
                  }

                  function showContextMenu(domain, x, y) {
                    contextTarget = domain;
                    domainInput.value = domain.dataset.queryDomain;
                    clientInput.value = domain.dataset.queryClient;
                    clientNameInput.value = domain.dataset.queryClientName;
                    const blocked = domain.dataset.queryDecision.startsWith('Blocked');
                    const effect = blocked ? 'allow' : 'block';
                    const action = blocked ? 'Allow' : 'Block';
                    const decision = domain.dataset.queryDecision;
                    const canFilter = !['Rewritten', 'Named client', 'IPv6 disabled', 'Private reverse lookup', 'Invalid'].includes(decision);
                    const bypassesRules = domain.dataset.queryClientBypassesRules === 'true';
                    effectInput.value = effect;
                    globalButton.textContent = `${action} ${domain.dataset.queryDomain} and its subdomains (global rule)`;
                    clientButton.textContent = `${action} ${domain.dataset.queryDomain} and its subdomains for ${domain.dataset.queryClientLabel}`;
                    globalButton.hidden = !canFilter;
                    clientButton.hidden = !canFilter || bypassesRules;
                    unavailable.hidden = canFilter;
                    clientUnavailable.hidden = !canFilter || !bypassesRules;
                    unavailable.textContent = `This query was ${decision.toLowerCase()}; filtering rules cannot change that answer.`;
                    clientUnavailable.textContent = 'This named client bypasses DNS filtering rules, so a client-specific rule would not affect it.';
                    contextMenu.hidden = false;
                    const bounds = contextMenu.getBoundingClientRect();
                    contextMenu.style.left = `${Math.max(8, Math.min(x, innerWidth - bounds.width - 8))}px`;
                    contextMenu.style.top = `${Math.max(8, Math.min(y, innerHeight - bounds.height - 8))}px`;
                    (canFilter ? globalButton : unavailable).focus();
                  }

                  async function refresh(force) {
                    if (refreshing || (!force && paused())) return;
                    refreshing = true;
                    refreshButton.disabled = true;
                    refreshButton.textContent = 'Refreshing...';
                    try {
                      const reply = await fetch(activity.dataset.source);
                      if (reply.status === 401) {
                        location.assign('/');
                        return;
                      }
                      if (!reply.ok || reply.redirected) throw new Error('Refresh failed');
                      const html = await reply.text();
                      if (force || !paused()) activity.innerHTML = html;
                      refreshStatus.textContent = `Updated at ${new Date().toLocaleTimeString()}`;
                    } catch {
                      refreshStatus.textContent = 'Refresh failed';
                    } finally {
                      secondsRemaining = refreshIntervalSeconds;
                      refreshing = false;
                      refreshButton.disabled = false;
                      updateButton();
                    }
                  }

                  refreshButton.addEventListener('click', () => refresh(true));
                  updateButton();
                  setInterval(() => {
                    if (paused()) {
                      updateButton();
                      return;
                    }
                    secondsRemaining--;
                    if (secondsRemaining <= 0) {
                      refresh(false);
                      return;
                    }
                    updateButton();
                  }, 1000);

                  activity.addEventListener('contextmenu', event => {
                    const domain = event.target.closest('[data-query-domain]');
                    if (!domain) return;
                    event.preventDefault();
                    showContextMenu(domain, event.clientX, event.clientY);
                  });
                  activity.addEventListener('click', event => {
                    const domain = event.target.closest('[data-query-domain]');
                    if (domain) showContextMenu(domain, event.clientX, event.clientY);
                  });

                  document.addEventListener('pointerdown', event => {
                    if (!contextMenu.contains(event.target)) contextMenu.hidden = true;
                  });
                  document.addEventListener('keydown', event => {
                    if (event.key !== 'Escape' || contextMenu.hidden) return;
                    contextMenu.hidden = true;
                    contextTarget?.focus();
                  });
                })();
                </script>
                """);
        return Document(title, body.ToString());
    }

    public static string ClientActivityPage(string client, string? clientName,
        DashboardStatistics.Breakdown activity, DateTime fromUtc, DateTime throughUtc)
    {
        string title = clientName is { Length: > 0 } name ? $"{name} ({client})" : client;
        var body = new StringBuilder($"""
            <div class="shell"><aside><p class="brand"><span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span>DNS Filter</p><nav aria-label="Main navigation">
            """);
        foreach ((string path, string label) in Pages)
            body.Append($"""<a href="/dashboard/{path}"{(path == "overview" ? " aria-current=\"page\"" : "")}>{label}</a>""");
        DashboardStatistics.Count[] blockedDomains = activity.Groups.Where(static group => group.Blocked > 0)
            .OrderByDescending(static group => group.Blocked).ThenBy(static group => group.Values[0], StringComparer.Ordinal)
            .Take(10).Select(static group => new DashboardStatistics.Count(group.Values[0], group.Blocked)).ToArray();
        body.Append($"""
            </nav></aside><div class="content"><header class="top"><strong>DNS administration</strong>
            <form method="post" action="/dashboard/sign-out"><button>Sign out</button></form>
            </header><main><div class="page-heading"><h1>Client activity</h1></div>
            <p class="page-description">DNS requests grouped for {Escape(title)}. Counts cover the last 24 hours and are saved in hourly totals every 30 seconds.</p>
            <dl class="metrics" aria-label="Client DNS activity">
              <div class="metric"><dt>Queries</dt><dd>{activity.Queries:N0}</dd></div>
              <div class="metric"><dt>Blocked</dt><dd><a href="#blocked-domains">{activity.Blocked:N0}</a><small class="metric-detail">{(activity.Queries == 0 ? 0 : (double)activity.Blocked / activity.Queries):P1}</small></dd></div>
              <div class="metric"><dt>Time range</dt><dd>{fromUtc.ToLocalTime():MMM d, HH:mm} to {throughUtc.ToLocalTime():MMM d, HH:mm}</dd></div>
            </dl>
            <div id="blocked-domains">{RankedPanel("Most blocked domains", blockedDomains, "client-blocked-domains")}</div>
            <section class="panel"><div class="section-head"><h2>Domains queried</h2><a href="/dashboard/overview">Back to overview</a></div>
            <div class="scroll"><table><thead><tr><th scope="col">Domain</th><th scope="col">Queries</th><th scope="col">Blocked</th><th scope="col">Blocked share</th></tr></thead><tbody>
            """);
        foreach (DashboardStatistics.Group group in activity.Groups)
        {
            string domain = group.Values[0];
            double blockedShare = group.Queries == 0 ? 0 : (double)group.Blocked / group.Queries;
            body.Append($"""<tr><td class="mono">{Escape(domain)}</td><td>{group.Queries:N0}</td><td>{group.Blocked:N0}</td><td>{blockedShare:P1}</td></tr>""");
        }
        if (activity.Groups.Length == 0)
            body.Append("<tr><td colspan=\"4\">No queries were recorded for this client in this period.</td></tr>");
        body.Append("</tbody></table></div></section></main></div></div>");
        return Document("Client activity", body.ToString());
    }

    public static string BlockedPage(DashboardStatistics.BlockedDistribution activity, string? domain, string? source)
    {
        string sourceQuery = source is null ? "" : "source=" + Uri.EscapeDataString(source);
        string domainLink = "/dashboard/blocked?" + (source is null ? "" : sourceQuery + "&amp;") + "domain=";
        string back = domain is null && source is null ? "/dashboard/overview" :
            domain is not null && source is not null ? "/dashboard/blocked?" + sourceQuery : "/dashboard/blocked";
        var body = new StringBuilder("""
            <div class="shell"><aside><p class="brand"><span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span>DNS Filter</p><nav aria-label="Main navigation">
            """);
        foreach ((string path, string label) in Pages)
            body.Append($"""<a href="/dashboard/{path}"{(path == "overview" ? " aria-current=\"page\"" : "")}>{label}</a>""");
        body.Append($"""
            </nav></aside><div class="content"><header class="top"><strong>DNS administration</strong>
            <form method="post" action="/dashboard/sign-out"><button>Sign out</button></form>
            </header><main><div class="page-heading"><h1>{(domain is null ? "Blocked queries" : "Blocked domain")}</h1></div>
            <p class="page-description">{(domain is null ? "Domains and clients with blocked DNS requests" : $"Clients blocked from reaching {Escape(domain)}")} in the last 24 hours. Counts are saved every 30 seconds.</p>
            <dl class="metrics"><div class="metric"><dt>Blocked queries</dt><dd>{activity.Total:N0}</dd></div></dl>
            <p><a href="{back}">Back to {(domain is null && source is null ? "overview" : "blocked queries")}</a></p>
            """);
        if (source is not null)
            body.Append($"""<p>Filtered by <strong>{Escape(BlockSourceLabel(source))}</strong>. Older blocks without client and domain details are excluded. <a href="/dashboard/blocked">Show all sources</a></p>""");
        else if (domain is null)
        {
            body.Append("""<section class="panel"><h2>Blocked by source</h2><div class="scroll"><table><thead><tr><th>Source</th><th>Blocked</th><th>Share of blocks</th></tr></thead><tbody>""");
            foreach (var item in activity.Sources)
            {
                double share = activity.Total == 0 ? 0 : (double)item.Value / activity.Total;
                string width = (100 * share).ToString("0.####", System.Globalization.CultureInfo.InvariantCulture);
                body.Append($"""
                    <tr><td><a href="/dashboard/blocked?source={Uri.EscapeDataString(item.Name)}">{Escape(BlockSourceLabel(item.Name))}</a>
                    <div class="source-track"><div style="width:{width}%"></div></div></td>
                    <td>{item.Value:N0}</td><td>{share:P1}</td></tr>
                    """);
            }
            if (activity.Sources.Length == 0)
                body.Append("""<tr><td colspan="3">No blocked queries in this period.</td></tr>""");
            body.Append("</tbody></table></div></section>");
        }
        if (domain is null)
        {
            body.Append("""<section class="panel"><h2>Most blocked domains</h2><div class="scroll"><table><thead><tr><th>Domain</th><th>Blocked</th><th>Share</th></tr></thead><tbody>""");
            foreach (DashboardStatistics.Count item in activity.Domains)
            {
                double share = activity.Total == 0 ? 0 : (double)item.Value / activity.Total;
                body.Append($"""<tr><td class="mono"><a href="{domainLink}{Escape(Uri.EscapeDataString(item.Name))}">{Escape(item.Name)}</a></td><td>{item.Value:N0}</td><td>{share:P1}</td></tr>""");
            }
            if (activity.Domains.Length == 0)
                body.Append("<tr><td colspan=\"3\">No blocked queries in this period.</td></tr>");
            body.Append("</tbody></table></div></section>");
        }
        body.Append("""<section class="panel"><h2>Clients with blocked queries</h2><div class="scroll"><table><thead><tr><th>Client</th><th>Blocked</th>""");
        if (domain is null)
            body.Append("<th>Most blocked domain</th><th>Blocked for domain</th>");
        else
            body.Append("<th>Share</th>");
        body.Append("</tr></thead><tbody>");
        foreach (DashboardStatistics.BlockedClient client in activity.Clients)
        {
            body.Append($"""<tr><td class="mono"><a href="/dashboard/client-activity?client={Escape(Uri.EscapeDataString(client.Client))}">{Escape(client.Client)}</a></td><td>{client.Total:N0}</td>""");
            if (domain is null)
                body.Append($"""<td class="mono"><a href="{domainLink}{Escape(Uri.EscapeDataString(client.Domain))}">{Escape(client.Domain)}</a></td><td>{client.DomainCount:N0}</td>""");
            else
                body.Append($"<td>{(activity.Total == 0 ? 0 : (double)client.Total / activity.Total):P1}</td>");
            body.Append("</tr>");
        }
        if (activity.Clients.Length == 0)
            body.Append($"<tr><td colspan=\"{(domain is null ? 4 : 3)}\">No blocked queries in this period.</td></tr>");
        body.Append("</tbody></table></div></section></main></div></div>");
        return Document("Blocked queries", body.ToString());
    }

    private static string Document(string title, string body) => $"""
        <!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>{title} | DNS Filter</title><link rel="stylesheet" href="/dashboard.css"></head><body>{body}</body></html>
        """;

    private static string Overview(ServiceState state, RecentQueries recent, DomainCheck.Result? result,
        DomainCheck.Request? request, HostPerformance.Snapshot? hostMetrics)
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
            {Activity("overview", state, recent, null, hostMetrics)}</div>
            """;
    }

    private static string CheckResult(DomainCheck.Result result)
    {
        string code = result.ResponseCode switch
        {
            0 => "NOERROR", 1 => "FORMERR", 2 => "SERVFAIL", 3 => "NXDOMAIN", 4 => "NOTIMP", 5 => "REFUSED",
            _ => result.ResponseCode.ToString()
        };
        string addresses = result.AddressAnswers.Length == 0 ? "" :
            $"<br>Returned address(es): {Escape(string.Join(", ", result.AddressAnswers))}";
        return $"""
            <div class="details-box section-note"><strong>{Escape(result.Query.Decision)} &middot; {code}
            &middot; {result.Answers} answer(s)</strong><br>Queried name: {Escape(result.Query.Domain)}
            <br>Requested by: {Escape(Client(result.Query))}
            {Reason(result.Query.Reason)}{addresses}</div>
            """;
    }

    private static string Activity(string page, ServiceState state, RecentQueries recent, QueryFilter? queryFilter,
        HostPerformance.Snapshot? hostMetrics) =>
        $"""<div id="activity" data-source="/dashboard/{page}/activity{(queryFilter is null ? "" : QueryString(queryFilter))}">{ActivityContent(page, state, recent, queryFilter, hostMetrics)}</div>""";

    public static string ActivityContent(string page, ServiceState state, RecentQueries recent, QueryFilter? queryFilter,
        HostPerformance.Snapshot? hostMetrics)
    {
        if (page == "queries")
            queryFilter ??= new QueryFilter("", "", "", "", "", "", "", 1, 25);
        RecentQueries.Query[] entries = recent.Read();
        var body = new StringBuilder();
        if (page == "overview")
        {
            body.Append(HostResources(hostMetrics));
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
            body.Append(Metrics(recent.Statistics.Last24Hours()));
        }
        RecentQueries.Query[] shown = entries;
        if (page == "queries" && queryFilter is not null)
            shown = entries.Where(query => Matches(query, queryFilter)).ToArray();
        int pageSize = queryFilter?.PageSize ?? 25;
        int pageNumber = queryFilter?.Page ?? 1;
        int pageCount = Math.Max(1, (shown.Length + pageSize - 1) / pageSize);
        pageNumber = Math.Min(pageNumber, pageCount);
        int first = (pageNumber - 1) * pageSize;
        body.Append(page == "queries" ? QueryFilters(queryFilter!) : "");
        body.Append("""<section class="panel query-table"><div class="section-head">""");
        body.Append(page == "overview"
            ? """<h2>Recent queries</h2><a href="/dashboard/queries">Open query log &rarr;</a>"""
            : $"""<h2>Recent queries</h2><span class="caption">Times are local &middot; {shown.Length:N0} matches in the recent in-memory window &middot; {recent.Dropped} dropped. Right-click a domain to add a matching block or allow rule globally or for that client.</span>""");
        body.Append($"""
            </div><div class="scroll"><table><thead><tr>
            <th scope="col">Time</th>{(page == "queries" ? "<th scope=\"col\">Type</th>" : "")}
            <th scope="col">Domain</th><th scope="col">Client</th><th scope="col">Decision</th>
            {(page == "queries" ? "<th scope=\"col\">Answer source</th>" : "")}
            </tr></thead><tbody>
            """);
        foreach (RecentQueries.Query query in (page == "overview" ? entries.Take(8) : shown.Skip(first).Take(pageSize)))
        {
            string decision = Escape(query.Decision);
            if (query.Reason is not null)
                decision = $"""<details><summary>{decision}</summary><div class="details-box">{Reason(query.Reason)}</div></details>""";
            string source = query.DashboardCheck ? """ <span class="tag">Dashboard check</span>""" : "";
            string type = page == "queries" ? $"<td>{Escape(TypeName(query.Type))}</td>" : "";
            string answerSource = page == "queries" ? $"<td>{Escape(SourceLabel(query))}</td>" : "";
            bool clientBypassesRules = (state.Settings.Clients ?? []).FirstOrDefault(client => client.Name == query.ClientName)?.BypassFilterRules == true;
            body.Append($"""<tr class="{(IsBlocked(query) ? "blocked-row" : "allowed-row")}"><td>{Time(query.Time)}</td>{type}<td><button type="button" class="query-domain-action mono" data-query-domain="{Escape(query.Domain)}" data-query-client="{Escape(query.Client)}" data-query-client-name="{Escape(query.ClientName ?? "")}" data-query-client-label="{Escape(Client(query))}" data-query-client-bypasses-rules="{clientBypassesRules.ToString().ToLowerInvariant()}" data-query-decision="{Escape(query.Decision)}" title="Right-click or select for domain actions">{Escape(query.Domain)}</button>{source}</td><td>{Escape(Client(query))}</td><td class="details-cell">{decision}</td>{answerSource}</tr>""");
        }
        if (entries.Length == 0)
            body.Append($"""<tr><td colspan="{(page == "queries" ? 6 : 4)}" class="muted">No queries recorded yet.</td></tr>""");
        else if (page == "queries" && shown.Length == 0)
            body.Append("""<tr><td colspan="6" class="muted">No recent queries match these filters.</td></tr>""");
        body.Append("</tbody></table></div></section>");
        if (page == "queries")
            body.Append(Pagination(queryFilter!, pageNumber, pageCount, shown.Length, first, pageSize));
        return body.ToString();
    }

    private static string HostResources(HostPerformance.Snapshot? metrics)
    {
        string cpu = metrics?.CpuPercent is double cpuPercent
            ? cpuPercent.ToString("0.0", CultureInfo.InvariantCulture) + "%" : "-";
        string memory = metrics?.UsedMemoryBytes is ulong used && metrics.TotalMemoryBytes is ulong total && total > 0
            ? $"{(double)used / total:P0} ({FormatBytes(used)} / {FormatBytes(total)})" : "-";
        string read = FormatRate(metrics?.DiskReadBytesPerSecond);
        string write = FormatRate(metrics?.DiskWriteBytesPerSecond);
        string sampled = metrics is null ? "" : $"<span class=\"host-health-time\">Updated {Time(metrics.SampledAt)}</span>";
        return $"""
            <section class="host-health" aria-label="Host resource usage">
              <strong>Host</strong><span>CPU <b>{cpu}</b></span><span>Memory <b>{memory}</b></span>
              <span>Disk read <b>{read}</b></span><span>Disk write <b>{write}</b></span>{sampled}
            </section>
            """;
    }

    private static string FormatRate(double? bytesPerSecond) => bytesPerSecond is double rate
        ? FormatBytes(rate) + "/s" : "-";

    private static string FormatBytes(double bytes)
    {
        string[] units = ["B", "KiB", "MiB", "GiB", "TiB"];
        int unit = 0;
        while (bytes >= 1024 && unit < units.Length - 1)
        {
            bytes /= 1024;
            unit++;
        }
        return $"{bytes.ToString(unit == 0 ? "0" : "0.0", CultureInfo.InvariantCulture)} {units[unit]}";
    }

    private static string QueryFilters(QueryFilter filter) => $"""
        <form class="query-filter-form" method="get" action="/dashboard/queries">
          <details class="query-filters"{(filter.Search.Length > 0 || filter.Client.Length > 0 || filter.Type.Length > 0 || filter.Decision.Length > 0 || filter.Source.Length > 0 || filter.From.Length > 0 || filter.To.Length > 0 ? " open" : "")}><summary>Advanced filtering</summary><div class="query-filter-grid">
            {Field("Domain", "search", filter.Search, "search", "placeholder=\"Exact or partial name\"")}
            {Field("Client IP or name", "client", filter.Client, "search", "placeholder=\"Address or registered name\"")}
            <label class="field">Record type<select name="type">{Options(QueryTypes, filter.Type)}</select></label>
            <label class="field">Decision<select name="decision">{Options([("", "All decisions"), ("blocked", "Blocked"), ("allowed", "Allowed"), ("forwarded", "Forwarded"), ("cached", "Cached"), ("rewritten", "Rewritten"), ("failed", "Failed")], filter.Decision)}</select></label>
            <label class="field">Answer source<select name="source">{Options([("", "Any source"), ("cache", "Cache"), ("upstream", "Upstream"), ("local", "Local rules"), ("failure", "Upstream failure")], filter.Source)}</select></label>
            {Field("From (local time)", "from", filter.From, "datetime-local", "")}
            {Field("To (local time)", "to", filter.To, "datetime-local", "")}
            <label class="field">Rows<select name="size">{Options([("25", "25"), ("50", "50"), ("100", "100")], filter.PageSize.ToString(System.Globalization.CultureInfo.InvariantCulture))}</select></label>
          </div><div class="query-filter-actions"><button class="primary">Apply filters</button><a href="/dashboard/queries">Clear filters</a></div></details>
          <input type="hidden" name="page" value="1">
        </form>
        """;

    private static string Pagination(QueryFilter filter, int page, int pages, int count, int first, int size)
    {
        int start = count == 0 ? 0 : first + 1;
        int end = Math.Min(count, first + size);
        return $"""
            <nav class="pagination" aria-label="Query log pages">
              <span class="caption">Showing {start:N0}-{end:N0} of {count:N0}</span>
              {(page > 1 ? $"""<a href="/dashboard/queries{QueryString(filter with { Page = page - 1 })}">Previous</a>""" : """<span class="disabled">Previous</span>""")}
              <span>Page {page:N0} of {pages:N0}</span>
              {(page < pages ? $"""<a href="/dashboard/queries{QueryString(filter with { Page = page + 1 })}">Next</a>""" : """<span class="disabled">Next</span>""")}
            </nav>
            """;
    }

    private static string QueryString(QueryFilter filter) =>
        $"?search={Uri.EscapeDataString(filter.Search)}&client={Uri.EscapeDataString(filter.Client)}&type={Uri.EscapeDataString(filter.Type)}&decision={Uri.EscapeDataString(filter.Decision)}&source={Uri.EscapeDataString(filter.Source)}&from={Uri.EscapeDataString(filter.From)}&to={Uri.EscapeDataString(filter.To)}&size={filter.PageSize}&page={filter.Page}";

    private static bool Matches(RecentQueries.Query query, QueryFilter filter) =>
        (filter.Search.Length == 0 || query.Domain.Contains(filter.Search, StringComparison.OrdinalIgnoreCase)) &&
        (filter.Client.Length == 0 || query.Client.Contains(filter.Client, StringComparison.OrdinalIgnoreCase) ||
            (query.ClientName?.Contains(filter.Client, StringComparison.OrdinalIgnoreCase) ?? false)) &&
        (filter.Type.Length == 0 || query.Type.ToString(System.Globalization.CultureInfo.InvariantCulture) == filter.Type) &&
        (filter.Decision switch
        {
            "blocked" => IsBlocked(query),
            "allowed" => query.Decision == "Allowed",
            "forwarded" => query.Decision == "Forwarded",
            "cached" => query.Decision == "Cached",
            "rewritten" => query.Decision == "Rewritten",
            "failed" => query.Decision == "Failed",
            _ => true
        }) &&
        (filter.Source.Length == 0 || QuerySource(query) == filter.Source) &&
        MatchesTime(query.Time, filter.From, filter.To);

    private static bool MatchesTime(DateTimeOffset time, string fromText, string toText)
    {
        const System.Globalization.DateTimeStyles LocalDateStyles = System.Globalization.DateTimeStyles.AssumeLocal;
        bool hasFrom = DateTime.TryParseExact(fromText, "yyyy-MM-dd'T'HH:mm", System.Globalization.CultureInfo.InvariantCulture,
            LocalDateStyles, out DateTime from);
        bool hasTo = DateTime.TryParseExact(toText, "yyyy-MM-dd'T'HH:mm", System.Globalization.CultureInfo.InvariantCulture,
            LocalDateStyles, out DateTime to);
        DateTime localTime = time.ToLocalTime().DateTime;
        return (!hasFrom || localTime >= from) && (!hasTo || localTime < to.AddMinutes(1));
    }

    private static string QuerySource(RecentQueries.Query query) => query.Upstream is not null ? "upstream" :
        query.Decision == "Cached" ? "cache" : query.Decision == "Failed" ? "failure" :
        query.Decision is "Forwarded" or "Blocked by upstream answer" ? "upstream" : "local";

    private static string SourceLabel(RecentQueries.Query query) => query.Upstream ?? (QuerySource(query) switch
    {
        "cache" => "Cache",
        "upstream" => "Upstream",
        "failure" => "Upstream failure",
        _ => "Local rule"
    });

    private static string TypeName(ushort type) => type switch
    {
        1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT",
        28 => "AAAA", 33 => "SRV", 64 => "SVCB", 65 => "HTTPS", _ => $"TYPE{type}"
    };

    private static bool IsBlocked(RecentQueries.Query query) =>
        query.Decision.StartsWith("Blocked", StringComparison.Ordinal);

    public static QueryFilter ReadQueryFilter(IQueryCollection query)
    {
        string search = query["search"].ToString();
        string client = query["client"].ToString();
        string type = query["type"].ToString();
        if (!QueryTypes.Any(option => option.Value == type))
            type = "";
        string decision = query["decision"].ToString();
        if (decision is not ("" or "blocked" or "allowed" or "forwarded" or "cached" or "rewritten" or "failed"))
            decision = "";
        string source = query["source"].ToString();
        if (source is not ("" or "cache" or "upstream" or "local" or "failure"))
            source = "";
        string from = ValidLocalDate(query["from"].ToString());
        string to = ValidLocalDate(query["to"].ToString());
        int page = int.TryParse(query["page"], out int requestedPage) ? Math.Max(1, requestedPage) : 1;
        int pageSize = int.TryParse(query["size"], out int requestedSize) && requestedSize is 25 or 50 or 100
            ? requestedSize : 25;
        return new QueryFilter(search, client, type, decision, source, from, to, page, pageSize);
    }

    private static string ValidLocalDate(string value) => DateTime.TryParseExact(value, "yyyy-MM-dd'T'HH:mm",
        System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out _) ? value : "";

    private static string Metrics(DashboardStatistics.Activity activity)
    {
        var body = new StringBuilder();
        double ratio = activity.Total == 0 ? 0 : (double)activity.Blocked / activity.Total;
        body.Append($"""
            <dl class="metrics" aria-label="DNS activity in the last 24 hours">
            <div class="metric"><dt>Queries</dt><dd>{activity.Total:N0}</dd></div>
            <div class="metric blocked-overview"><dt>Blocked</dt><dd><a href="/dashboard/blocked">{activity.Blocked:N0}</a><small class="metric-detail">{ratio:P1}</small></dd>
            {BlockAttribution(activity.BlockAttribution, activity.Blocked)}</div>
            <div class="metric"><dt>Active clients</dt><dd>{activity.ActiveClients:N0}</dd></div></dl>
            <section class="panel activity-chart"><div class="section-head"><h2>DNS activity</h2>
            <span class="caption">Last 24 hours</span></div><div class="chart chart-24" role="group" aria-label="DNS queries per hour over the last 24 hours">
            """);
        long max = Math.Max(1, activity.Hours.Max(static item => item.Value));
        foreach ((string label, long value, long blocked) in activity.Hours)
        {
            int height = (int)(100 * value / max);
            int blockedShare = value == 0 ? 0 : (int)(100 * blocked / value);
            string description = $"{label}: {value:N0} queries, {blocked:N0} blocked";
            body.Append($"""<div class="bar" role="img" aria-label="{description}" title="{description}" style="--value:{height}%;--blocked:{blockedShare}%"><b></b></div>""");
        }
        body.Append($"""
            </div><div class="chart-axis"><span>{Escape(activity.Hours[0].Label)}</span><span>{Escape(activity.Hours[^1].Label)}</span></div>
            <div class="legend"><span>Answered queries</span><span>Blocked</span></div></section>
            <div class="stats-grid">
            {RankedPanel("Most active clients", activity.TopClients, "clients")}
            {RankedPanel("Most queried domains", activity.TopDomains, "domains")}
            {RankedPanel("Most blocked domains", activity.TopBlockedDomains, "blocked-domains")}
            {RankedPanel("Query types", activity.Types, "types")}
            {RankedPanel("Answer sources", activity.Sources, "sources")}
            </div>
            """);
        return body.ToString();
    }

    private static string BlockAttribution(DashboardStatistics.Count[] counts, long blocked)
    {
        if (counts.Length == 0 || blocked == 0)
            return "";
        ReadOnlySpan<string> colors = ["#337ab7", "#f0ad4e", "#7952a3", "#5cb85c", "#d9534f", "#48a9a6", "#a76b43", "#66788a"];
        var segments = new StringBuilder();
        int previousColor = -1;
        foreach (DashboardStatistics.Count item in counts)
        {
            if (item.Value <= 0)
                continue;
            uint hash = 2166136261;
            foreach (char character in item.Name)
                hash = unchecked((hash ^ character) * 16777619);
            int color = (int)(hash % (uint)colors.Length);
            if (color == previousColor)
                color = (color + 1) % colors.Length;
            previousColor = color;
            double share = (double)item.Value / blocked;
            string description = $"{BlockSourceLabel(item.Name)}: {item.Value:N0} ({share:P1})";
            segments.Append($"""<span class="block-segment" tabindex="0" role="img" aria-label="{Escape(description)}" data-tooltip="{Escape(description)}" style="--segment-color:{colors[color]};flex-grow:{item.Value}"></span>""");
        }
        return $"""<div class="block-attribution" role="group" aria-label="Blocked query sources">{segments}</div>""";
    }

    private static string BlockSourceLabel(string source)
    {
        const string safeBrowsing = "Safe Browsing: ";
        bool safe = source.StartsWith(safeBrowsing, StringComparison.Ordinal);
        string address = safe ? source[safeBrowsing.Length..] : source;
        if (!Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) || uri.Scheme is not ("http" or "https"))
            return source;
        string file = Path.GetFileName(uri.AbsolutePath);
        string label = file.Length == 0 ? uri.Host : $"{file} ({uri.Host})";
        return safe ? safeBrowsing + label : label;
    }

    internal static string RankedPanel(string title, DashboardStatistics.Count[] counts, string kind)
    {
        long max = Math.Max(1, counts.Select(static item => item.Value).DefaultIfEmpty().Max());
        var rows = new StringBuilder();
        foreach (DashboardStatistics.Count item in counts.Take(kind is "clients" or "domains" ? 10 : int.MaxValue))
        {
            int share = (int)(100 * item.Value / max);
            string label = kind == "clients"
                ? $"""<a class="mono" href="/dashboard/client-activity?client={Escape(Uri.EscapeDataString(item.Name))}" aria-label="View domains queried by {Escape(item.Name)}">{Escape(item.Name)}</a>"""
                : kind == "blocked-domains"
                    ? $"""<a class="mono" href="/dashboard/blocked?domain={Escape(Uri.EscapeDataString(item.Name))}">{Escape(item.Name)}</a>"""
                    : $"""<span class="mono">{Escape(item.Name)}</span>""";
            rows.Append($"""<li>{label}<strong>{item.Value:N0}</strong><i style="--share:{share}%"></i></li>""");
        }
        if (counts.Length == 0)
            rows.Append("<li class=\"muted\">No queries in this period.</li>");
        return $"""<section class="panel ranked-panel {kind}"><div class="section-head"><h2>{title}</h2><span class="caption">Last 24 hours</span></div><ol>{rows}</ol></section>""";
    }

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
        FilterLists.Row[] lists = state.Lists;
        LocalRewrites.Entry[] rewrites = state.Rewrites;
        body.Append($"""
            <div class="filter-counts"><span><strong>{safeBrowsing.Length:N0}</strong> Safe Browsing lists</span>
            <span><strong>{lists.Length:N0}</strong> Filter lists</span><span><strong>{rewrites.Length:N0}</strong> DNS rewrites</span></div>
            <nav class="section-tabs" aria-label="Filtering sections"><a class="active" href="#safe-browsing">Safe Browsing</a>
            <a href="#filter-lists">Filter lists</a><a href="#rewrites">DNS rewrites</a><a href="#custom-rules">Custom rules</a></nav>
            <section class="panel filter-section" id="safe-browsing"><div class="section-head"><h2>Safe Browsing</h2><a href="/dashboard/filtering/log">View refresh log</a></div>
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
            <section class="panel filter-section" id="filter-lists"><div class="section-head"><h2>Filter lists</h2><a href="/dashboard/filtering/log">View refresh log</a></div>
            <p class="caption">Blocklists stop matching domains; allowlists let matching domains through ordinary block rules. The resolver downloads these rules and applies them locally.</p>
            {Notice(state.ListsBusy ? "Updating filter lists. Reload this page to see the result." : state.ListError, state.ListError is not null)}
            <form class="toolbar" method="post" action="/dashboard/filtering/list">
              {Hidden("operation", "add")}{Field("HTTPS list URL", "url", "", "url", "required")}
              <label class="field">List type<select name="kind"><option value="block">Blocklist</option><option value="allow">Allowlist</option></select></label>
              <button class="primary"{disabled}>Add list</button>
            </form>
            <div class="scroll section-note"><table><thead><tr><th scope="col">List URL</th><th scope="col">Type</th>
            <th scope="col">Status</th><th scope="col">Last successful update</th><th scope="col">Actions</th></tr></thead><tbody>
            """);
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
            <section class="panel filter-section" id="rewrites"><h2>DNS rewrites</h2>
            <p class="caption">Give a name a specific DNS answer, such as an address for a device on your home network.</p>
            <details class="section-note"><summary>Add rewrite</summary>{RewriteForm(null)}</details>
            <div class="scroll section-note"><table><thead><tr><th scope="col">Hostname</th><th scope="col">Destination</th>
            <th scope="col">Actions</th></tr></thead><tbody>
            """);
        if (rewrites.Length == 0)
            body.Append("""<tr><td colspan="3" class="muted">No DNS rewrites configured.</td></tr>""");
        foreach (LocalRewrites.Entry rewrite in rewrites)
            body.Append($"""
                <tr><td class="mono">{Escape(rewrite.Hostname)}</td><td class="mono">{Escape(rewrite.Destination)}</td>
                <td><details><summary>Edit or delete</summary>{RewriteForm(rewrite)}</details></td></tr>
                """);
        body.Append($"""
            </tbody></table></div></section>
            <section class="panel filter-section" id="custom-rules"><h2>Custom rules</h2>{ConfigStatus(state.UpdateStatus)}
            <p class="caption">Rules you enter directly for blocking, allowing, filtering by client, or rewriting DNS answers.</p>
            <details class="rule-help section-note"><summary>Rule syntax help and examples</summary>
              <p class="caption">Add one rule per line. Blank lines and lines beginning with ! or # are ignored.</p>
              <div class="scroll section-note"><table><thead><tr><th scope="col">Rule type</th><th scope="col">Example</th><th scope="col">What it does</th></tr></thead><tbody>
                <tr><td>Block a domain and its subdomains</td><td><code>||ads.example.com^</code></td><td>Blocks ads.example.com and names below it.</td></tr>
                <tr><td>Allow a domain and its subdomains</td><td><code>@@||safe.example.com^</code></td><td>Allows the domain even when a filter list blocks it.</td></tr>
                <tr><td>Wildcard match</td><td><code>||ads*.example.com^</code></td><td>The * matches any sequence of characters.</td></tr>
                <tr><td>Regular expression</td><td><code>/^ads[0-9]*\.example\.com$/</code></td><td>Matches query names using a regular expression.</td></tr>
                <tr><td>Hosts-file entry</td><td><code>0.0.0.0 ads.example.com</code></td><td>Maps the listed exact name to the given address; 0.0.0.0 is commonly used to block it.</td></tr>
                <tr><td>Limit by DNS query type</td><td><code>||example.com^$dnstype=AAAA</code></td><td>Applies only to AAAA queries. Separate multiple types with |, such as A|AAAA.</td></tr>
                <tr><td>Limit by client address or name</td><td><code>||example.com^$client=192.168.1.25</code></td><td>Applies only to that client. Client names from the Clients page can also be used.</td></tr>
                <tr><td>Limit by client tag</td><td><code>||example.com^$ctag=device_phone|os_android</code></td><td>Applies to clients with either listed tag. Prefix a tag with ~ to exclude it.</td></tr>
                <tr><td>Exclude domains from a rule</td><td><code>||example.com^$denyallow=trusted.example.com</code></td><td>Does not apply this rule to the listed domain or its subdomains.</td></tr>
                <tr><td>Important block or allow</td><td><code>||example.com^$important</code><br><code>@@||safe.example.com^$important</code></td><td>An important block overrides ordinary allow rules. An important allow overrides ordinary block rules.</td></tr>
                <tr><td>Disable a matching rule</td><td><code>||ads.example.com^$badfilter</code></td><td>Disables the matching rule from a filter list. Copy its pattern and options, then add $badfilter.</td></tr>
              </tbody></table></div>
              <h3>DNS rewrite rules</h3>
              <p class="caption">Use <code>||name.example^$dnsrewrite=VALUE</code>. For typed records, VALUE is <code>NOERROR;TYPE;DATA</code>.</p>
              <div class="scroll section-note"><table><thead><tr><th scope="col">Record type</th><th scope="col">Example rule</th></tr></thead><tbody>
                <tr><td>A</td><td><code>||router.home.arpa^$dnsrewrite=192.168.1.1</code></td></tr>
                <tr><td>AAAA</td><td><code>||router.home.arpa^$dnsrewrite=NOERROR;AAAA;2001:db8::1</code></td></tr>
                <tr><td>CNAME</td><td><code>||www.example.com^$dnsrewrite=NOERROR;CNAME;site.example.net</code></td></tr>
                <tr><td>PTR</td><td><code>||1.1.168.192.in-addr.arpa^$dnsrewrite=NOERROR;PTR;router.home.arpa</code></td></tr>
                <tr><td>MX</td><td><code>||example.com^$dnsrewrite=NOERROR;MX;10 mail.example.com</code></td></tr>
                <tr><td>TXT</td><td><code>||example.com^$dnsrewrite=NOERROR;TXT;hello</code></td></tr>
                <tr><td>SRV</td><td><code>||_sip._tcp.example.com^$dnsrewrite=NOERROR;SRV;0 5 5060 sip.example.com</code></td></tr>
                <tr><td>SVCB</td><td><code>||service.example.com^$dnsrewrite=NOERROR;SVCB;1 target.example.com alpn=h2</code></td></tr>
                <tr><td>HTTPS</td><td><code>||service.example.com^$dnsrewrite=NOERROR;HTTPS;1 target.example.com alpn=h2</code></td></tr>
                <tr><td>NXDOMAIN response</td><td><code>||missing.example.com^$dnsrewrite=NXDOMAIN;;</code></td></tr>
              </tbody></table></div>
              <p class="caption section-note">Combine rewrite options with commas, for example <code>||router.home.arpa^$dnsrewrite=192.168.1.1,dnstype=A</code> to rewrite only A queries. Unsupported lines are skipped when rules load.</p>
            </details>
            <form method="post" action="/dashboard/filtering/rules">
              <label class="field">Rules<textarea name="rules">{Escape(state.Settings.CustomRules)}</textarea></label>
              <button class="primary">Save custom rules</button>
            </form></section>
            """);
        return body.ToString();
    }

    public static string Log(string text) => Document("Filter list refresh log", $"""
        <main class="content"><p><a href="/dashboard/filtering">&larr; Filtering</a></p>
        <h1>Latest filter list refresh failure</h1>
        <p class="page-description">Details from the latest failed filter list download. The resolver keeps using the last successfully downloaded rules when available.</p>
        <section class="panel">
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
                {Field("DNS hostname (optional)", "dns-hostname", selected?.DnsHostname, "text", "maxlength=\"63\" autocapitalize=\"none\" spellcheck=\"false\"")}
                <p class="caption">Creates a local short DNS name for these addresses. Other devices can find it if they send DNS requests to this resolver. Use exact IP addresses, not a CIDR range. To also answer names with your clients' DNS suffix, set that suffix under Settings &gt; Local DNS domain. If no domain is set, add a final dot when looking up the exact name, for example <code>homehub.</code>.</p>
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
            <p class="caption">'Use network settings' inherits global behavior. Custom options apply only to the associated addresses. A DNS hostname creates a local A or AAAA record for those exact IPs.</p>
            <div class="scroll"><table><thead><tr><th scope="col">Client</th><th scope="col">IP or CIDR</th>
            <th scope="col">DNS hostname</th><th scope="col">DNS filter rules</th><th scope="col">Service blocking</th><th scope="col">Safe Search</th><th scope="col">Actions</th></tr></thead><tbody>
            """);
        foreach (ClientRegistration client in clients)
            output.Append($"""
                <tr><td>{Escape(client.Name)}</td><td class="mono">{Escape(string.Join(", ", client.Addresses))}</td>
                <td class="mono">{Escape(client.DnsHostname ?? "-")}</td>
                <td>{(client.BypassFilterRules ? "Bypass" : "Network settings")}</td>
                <td>{(client.UseGlobalServices ? "Network settings" : client.ServicePolicy is null ? "Off" : "Custom")}</td>
                <td>{(client.SafeSearchProviders is null ? "Network settings" : client.SafeSearchProviders.Length == 0 ? "Off" : Escape(string.Join(", ", client.SafeSearchProviders)))}</td>
                <td><a href="/dashboard/clients?edit={Escape(Uri.EscapeDataString(client.Name))}">Edit</a></td></tr>
                """);
        if (clients.Length == 0)
            output.Append("""<tr><td colspan="7" class="muted">No named clients configured.</td></tr>""");
        output.Append("</tbody></table></div></section>");
        return output.ToString();
    }

    private static string Settings(ServiceState.Edit edit, ServiceState.Status status, string[] excludedDomains)
    {
        var blocking = edit.Blocking ?? BlockingResponse.DefaultSettings;
        return $"""
            <nav class="section-tabs settings-tabs" aria-label="Settings sections">
              <a class="active" href="#dns-settings">DNS</a><a href="#network-settings">Network defaults</a>
              <a href="#filtering-settings">Filtering defaults</a>
            </nav>
            <form method="post" action="/dashboard/settings/save">
            <div class="settings-grid"><section class="panel settings-card" id="dns-settings"><h2>DNS resolver</h2>
            {Field("Primary DNS upstream", "upstream", edit.Upstream, "text", "required")}
            <p class="caption">Use an IP address for plain DNS, such as 1.1.1.1. Port 53 is used unless you add :port. For DNS-over-TLS, use tls://server-name; it uses port 853 unless you specify another port. The name is resolved when saved, and the certificate is checked against it on connection.</p>
            {Field("Local DNS domain (optional)", "localDomain", edit.LocalDomain, "text", "autocapitalize=\"none\" spellcheck=\"false\" placeholder=\"localdomain\"")}
            <p class="caption">When set, a named-client hostname such as <code>homehub</code> also answers for <code>homehub.localdomain</code> if the domain is <code>localdomain</code>. Enter the domain suffix used by your clients, without a leading dot. Leave blank to match only the exact hostname.</p>
            <label class="field">Fallback DNS upstreams, one per line
              <textarea name="fallbackUpstreams" rows="3">{Escape(string.Join(Environment.NewLine, edit.FallbackUpstreams ?? []))}</textarea>
              <small>Use the same formats as the primary upstream. Fallbacks are tried in the order listed.</small></label>
            <label class="field">Blocking response<select name="mode">{Options([("nxdomain", "NXDOMAIN"), ("refused", "REFUSED"),
                ("null_ip", "Zero IP address"), ("custom_ip", "Custom IP address"), ("default", "Use hosts-file addresses")], blocking.Mode)}</select></label>
            <div class="form-grid">{Field("Custom IPv4 address", "ipv4", blocking.Ipv4, "text", "")}
                {Field("Custom IPv6 address", "ipv6", blocking.Ipv6, "text", "")}</div>
            {Field("Blocked response, rewrite, and local DNS record TTL (seconds)", "ttl", blocking.Ttl.ToString(), "number", """min="0" max="4294967295" required""")}
            <label class="field check-field"><input type="checkbox" name="disableIpv6" value="true"{(edit.DisableIpv6 ? " checked" : "")}>
              <span><strong>Disable IPv6 DNS answers</strong><small>AAAA queries return no IPv6 addresses. IPv6 hints are removed from HTTPS and SVCB answers.</small></span></label>
            <label class="field check-field"><input type="checkbox" name="neverForwardPrivateReverseLookups" value="true"{(edit.NeverForwardPrivateReverseLookups ? " checked" : "")}>
              <span><strong>Never forward reverse lookups for private IP ranges</strong><small>PTR lookups for private IPv4 and IPv6 unique-local addresses return NXDOMAIN locally.</small></span></label>
            </section>
            <section class="panel settings-card" id="network-settings"><h2>Network defaults</h2>
            {ServiceEditor(edit.GlobalServicePolicy)}
            </section>
            <section class="panel settings-card" id="filtering-settings"><h2>Filtering defaults</h2>
            <fieldset class="section-note"><legend>Safe Search</legend>{Choices("provider", Providers, edit.SafeSearchProviders ?? [])}</fieldset>
            </section>
            <section class="settings-save panel">{ConfigStatus(status)}<button class="primary">Save network settings</button></section>
            </div></form>
            <details class="advanced-settings"><summary>Advanced settings</summary>
            <section><h2>Never log these hostnames</h2>
            <p class="caption">One exact hostname per line. Matching requests still resolve normally but are omitted from recent queries, DNS query files, and dashboard statistics. Hostnames already recorded remain in retained history until it expires.</p>
            <form method="post" action="/dashboard/settings/log-exclusions">
            <label class="field">Excluded hostnames<textarea name="domains" rows="5">{Escape(string.Join(Environment.NewLine, excludedDomains))}</textarea></label>
            <button>Save</button></form></section></details>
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
