using System.Globalization;
using System.Net;

internal static class DashboardRoutes
{
    private const string Overview = "/dashboard/overview";

    public static void Map(WebApplication app, ResolverRuntime runtime, RecentQueries recent)
    {
        using Stream resource = typeof(DashboardRoutes).Assembly.GetManifestResourceStream("Dashboard.css")!;
        using var reader = new StreamReader(resource);
        string css = reader.ReadToEnd();
        app.MapGet("/dashboard.css", () => Results.Text(css, "text/css; charset=utf-8"));
        app.MapGet("/", (HttpContext context) => ServiceApp.Valid(context, runtime.State)
            ? Results.Redirect(Overview) : Html(Dashboard.Login(runtime.State.NeedsSetup, null), 200));
        app.MapGet("/dashboard/filtering/log", (HttpContext context) => ServiceApp.Valid(context, runtime.State)
            ? Html(Dashboard.Log(runtime.State.ReadListErrorLog()), 200) : Results.Redirect("/"));
        app.MapGet("/dashboard/logs/download", (HttpContext context) =>
        {
            if (!ServiceApp.Valid(context, runtime.State))
                return Results.Unauthorized();
            string kind = context.Request.Query["kind"].ToString();
            string name = context.Request.Query["file"].ToString();
            FileInfo? file = runtime.State.Logs.Files(kind).FirstOrDefault(item => item.Name == name);
            if (file is null)
                return Results.NotFound();
            try
            {
                return Results.File(new FileStream(file.FullName, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.Asynchronous),
                    "application/x-ndjson", file.Name);
            }
            catch (FileNotFoundException) { return Results.NotFound(); }
        });
        app.MapGet("/dashboard/client-activity", (HttpContext context) =>
        {
            if (!ServiceApp.Valid(context, runtime.State))
                return Results.Redirect("/");
            if (!IPAddress.TryParse(context.Request.Query["client"], out IPAddress? address))
                return Results.BadRequest("A valid client IP address is required.");

            DateTime now = DateTime.UtcNow;
            DateTime through = new(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc);
            DateTime from = through.AddHours(-23);
            var filter = new DashboardStatistics.Filter(from, through, address.ToString(), null, null, null, null,
                [DashboardStatistics.Dimension.Domain]);
            DashboardStatistics.Breakdown activity = runtime.State.Logs.Statistics.Query(filter);
            return Html(Dashboard.ClientActivityPage(address.ToString(), null, activity, from, through), 200);
        });
        app.MapGet("/dashboard/blocked", (HttpContext context) =>
        {
            if (!ServiceApp.Valid(context, runtime.State))
                return Results.Redirect("/");
            string? domain = context.Request.Query.TryGetValue("domain", out var value)
                ? value.ToString().Trim().TrimEnd('.').ToLowerInvariant() : null;
            if (domain is { Length: 0 or > 253 })
                return Results.BadRequest("Enter a valid domain.");
            string? source = context.Request.Query["source"].FirstOrDefault();
            return Html(Dashboard.BlockedPage(runtime.State.Logs.Statistics.BlockedActivity(domain, source), domain, source), 200);
        });
        app.MapGet("/dashboard/{page}", (HttpContext context, string page) =>
        {
            if (!Dashboard.HasPage(page))
                return Results.NotFound();
            if (!ServiceApp.Valid(context, runtime.State))
                return Results.Redirect("/");
            string? notice = context.Request.Query["status"].ToString() switch
            {
                "queued" => "Update queued. Reload this page to see the applied result.",
                "saved" => "Changes saved.",
                "rule-added" => $"Added {(context.Request.Query["effect"] == "allow" ? "an allow" : "a block")} rule for {context.Request.Query["domain"]} and its subdomains" +
                    (context.Request.Query["scope"] == "client" ? $" for {context.Request.Query["client"]}." : " for all clients."),
                _ => null
            };
            string? editor = context.Request.Query.TryGetValue("edit", out var edit) ? edit.ToString() : null;
            var logFilter = page == "logs" ? new Dashboard.LogFilter(context.Request.Query["kind"].ToString(),
                context.Request.Query["date"].ToString()) : null;
            var queryFilter = page == "queries" ? Dashboard.ReadQueryFilter(context.Request.Query) : null;
            return Html(Dashboard.Page(page, runtime.State, recent, notice, false, null, null, editor, logFilter,
                queryFilter, runtime.HostMetrics), 200);
        });
        app.MapGet("/dashboard/{page}/activity", (HttpContext context, string page) =>
        {
            if (!ServiceApp.Valid(context, runtime.State, false))
                return Results.Unauthorized();
            Dashboard.QueryFilter? queryFilter = page == "queries" ? Dashboard.ReadQueryFilter(context.Request.Query) : null;
            return page is "overview" or "queries"
                ? Html(Dashboard.ActivityContent(page, runtime.State, recent, queryFilter, runtime.HostMetrics), 200) : Results.NotFound();
        });
        app.MapPost("/dashboard/sign-in", async (HttpContext context) =>
        {
            IFormCollection form = await context.Request.ReadFormAsync(context.RequestAborted);
            string? token;
            try { token = runtime.State.SignIn(form["code"], form["password"], form["initialize"] == "1", ResolverLogs.AuditActor.From(context)); }
            catch (IOException error) { return Html(Dashboard.Login(runtime.State.NeedsSetup, error.Message), 503); }
            if (token is null)
                return Html(Dashboard.Login(runtime.State.NeedsSetup, "Sign-in failed. Check the password and setup code."), 401);
            ServiceApp.SetSession(context, token);
            return Results.Redirect(Overview);
        }).RequireRateLimiting("signin");
        app.MapPost("/dashboard/sign-out", (HttpContext context) =>
        {
            runtime.State.Authorize(context.Request.Cookies[ServiceApp.Cookie], true, false);
            context.Response.Cookies.Delete(ServiceApp.Cookie);
            return Results.Redirect("/");
        });
        app.MapPost("/dashboard/{page}/{action}", async (HttpContext context, string page, string action) =>
        {
            if (!Dashboard.HasPage(page))
                return Results.NotFound();
            if (!ServiceApp.Valid(context, runtime.State))
                return Results.Redirect("/");
            IFormCollection form = await context.Request.ReadFormAsync(context.RequestAborted);
            var actor = ResolverLogs.AuditActor.From(context);
            Dashboard.QueryFilter? queryFilter = page == "queries"
                ? Dashboard.ReadQueryFilter(context.Request.Query) : null;
            DomainCheck.Request? probe = null;
            string? ruleDomain = null;
            string? ruleEffect = null;
            string? ruleScope = null;
            string? ruleClientLabel = null;
            try
            {
                bool queued;
                switch (page, action)
                {
                    case ("overview", "check"):
                        if (!ushort.TryParse(form["type"], out ushort type) || type == 0)
                            throw new ArgumentException("Select a DNS record type.");
                        probe = new DomainCheck.Request(form["domain"].ToString(), form["client"].ToString(), type);
                        var result = DomainCheck.Run(runtime.State.Resolver, probe, context.Connection.RemoteIpAddress ?? IPAddress.Loopback, recent);
                        return Html(Dashboard.Page(page, runtime.State, recent, null, false, result, probe, null, null,
                            null, runtime.HostMetrics), 200);
                    case ("logs", "query-logging"):
                        runtime.State.SetQueryLogging(form["enabled"] == "1", actor);
                        return Redirect(page, "saved");
                    case ("logs", "retention"):
                        if (!int.TryParse(form["days"], out int days))
                            throw new ArgumentException("Enter a log retention period from 1 to 365 days.");
                        runtime.State.SetLogRetention(days, actor);
                        return Redirect(page, "saved");
                    case ("logs", "statistics-retention"):
                        if (!int.TryParse(form["days"], out int statisticsDays))
                            throw new ArgumentException("Enter a valid statistics retention period in days.");
                        runtime.State.SetStatisticsRetention(statisticsDays, actor);
                        return Redirect(page, "saved");
                    case ("logs", "diagnostics"):
                        var diagnosticLevels = new TraceLevels(form["default"].ToString(), form["resolver"].ToString(),
                            form["upstream"].ToString(), form["filtering"].ToString(), form["hostMetrics"].ToString(),
                            form["admin"].ToString(), form["storage"].ToString());
                        runtime.State.SetDiagnosticLevels(diagnosticLevels, actor);
                        return Redirect(page, "saved");
                    case ("settings", "log-exclusions"):
                        runtime.State.SetLogExclusions(form["domains"].ToString(), actor);
                        return Redirect(page, "saved");
                    case ("overview", "pause"):
                        if (!int.TryParse(form["seconds"], out int seconds) || seconds is < 0 or > 300)
                            throw new ArgumentException("Use a pause of up to 300 seconds.");
                        runtime.State.SetFilteringPause(seconds, actor);
                        return Results.Redirect(Overview);
                    case ("filtering", "schedule"):
                        if (!int.TryParse(form["hours"], out int hours) || hours is < 0 or > 168)
                            throw new ArgumentException("Enter a refresh interval from 0 to 168 hours.");
                        runtime.State.SetListRefreshHours(hours, actor);
                        return Redirect(page, "saved");
                    case ("filtering", "list"):
                        Guid.TryParse(form["id"], out Guid id);
                        queued = runtime.State.ScheduleListChange(new FilterLists.ListChange(form["operation"].ToString(), id,
                            form["url"].ToString(), form["kind"] == "allow"), actor);
                        break;
                    case ("filtering", "safe-browsing"):
                        Guid.TryParse(form["id"], out Guid safeBrowsingId);
                        queued = runtime.State.ScheduleSafeBrowsingChange(
                            new FilterLists.SafeBrowsingChange(form["operation"].ToString(), safeBrowsingId,
                                form["url"].ToString()), actor);
                        break;
                    case ("filtering", "rewrite"):
                        string oldHost = form["previous-host"].ToString();
                        var before = oldHost.Length == 0 ? null : new LocalRewrites.Entry(oldHost, form["previous-destination"].ToString());
                        var after = form["operation"] == "delete" ? null :
                            new LocalRewrites.Entry(form["hostname"].ToString(), form["destination"].ToString());
                        if (!runtime.State.ChangeRewrite(new LocalRewrites.Change(before, after), actor))
                            throw new ArgumentException("This rewrite changed. Reload the dashboard and try again.");
                        return Redirect(page, "saved");
                    case ("filtering", "rules"):
                        string rules = form["rules"].ToString();
                        queued = await runtime.State.ApplyDashboardChange(edit => edit with { CustomRules = rules }, actor);
                        break;
                    case ("queries", "rule"):
                        ruleDomain = form["domain"].ToString().Trim().TrimEnd('.');
                        if (!DomainFilter.IsDomain(ruleDomain))
                            throw new ArgumentException("Select a valid DNS domain from a query.");
                        ruleEffect = form["effect"].ToString();
                        if (ruleEffect is not ("allow" or "block"))
                            throw new ArgumentException("Select whether to block or allow this domain.");
                        ruleScope = form["scope"].ToString();
                        if (ruleScope is not ("global" or "client"))
                            throw new ArgumentException("Select whether this rule applies to all clients or one client.");
                        string rule = ruleEffect == "allow" ? $"@@||{ruleDomain}^$important" : $"||{ruleDomain}^$important";
                        if (ruleScope == "client")
                        {
                            if (!IPAddress.TryParse(form["client"].ToString(), out IPAddress? clientAddress))
                                throw new ArgumentException("The selected query has no valid client IP address.");
                            IPAddress normalizedAddress = clientAddress.IsIPv4MappedToIPv6
                                ? clientAddress.MapToIPv4() : clientAddress;
                            ClientRegistration? namedClient = (runtime.State.Settings.Clients ?? []).FirstOrDefault(client =>
                                client.Name == form["clientName"].ToString() && client.Addresses.Any(address =>
                                    ClientConstraint.TryReadNetwork(address, out IPNetwork network) && network.Contains(normalizedAddress)));
                            if (namedClient?.BypassFilterRules == true)
                                throw new ArgumentException("This client bypasses DNS filtering rules, so a client-specific rule would not affect it.");
                            string clientSelector = namedClient is null ? normalizedAddress.ToString() :
                                "'" + namedClient.Name.Replace("\\", "\\\\", StringComparison.Ordinal)
                                    .Replace("'", "\\'", StringComparison.Ordinal) + "'";
                            ruleClientLabel = namedClient is null ? normalizedAddress.ToString() :
                                $"{namedClient.Name} ({normalizedAddress})";
                            rule += $",client={clientSelector}";
                        }
                        queued = await runtime.State.ApplyDashboardChange(edit =>
                        {
                            if (FilterLists.Lines(edit.CustomRules).Any(line =>
                                string.Equals(line.Trim(), rule, StringComparison.OrdinalIgnoreCase)))
                                throw new ArgumentException("This rule already exists.");
                            string updatedRules = edit.CustomRules.TrimEnd();
                            return edit with { CustomRules = updatedRules.Length == 0 ? rule : updatedRules + Environment.NewLine + rule };
                        }, actor);
                        break;
                    case ("clients", "save"):
                        queued = await SaveClient(runtime.State, form, actor);
                        break;
                    case ("settings", "save"):
                        queued = await SaveSettings(runtime.State, form, actor);
                        break;
                    default:
                        return Results.NotFound();
                }
                if (queued && ruleDomain is not null)
                    return Results.Redirect($"/dashboard/queries?status=rule-added&effect={Uri.EscapeDataString(ruleEffect!)}&scope={Uri.EscapeDataString(ruleScope!)}&domain={Uri.EscapeDataString(ruleDomain)}&client={Uri.EscapeDataString(ruleClientLabel ?? "")}");
                return queued ? Redirect(page, action == "list" ? "queued" : "saved") :
                    Html(Dashboard.Page(page, runtime.State, recent, "An update is already queued. Try again shortly.", true, null, null, null, null, queryFilter, runtime.HostMetrics), 409);

            }
            catch (Exception error) when (error is ArgumentException or IOException or UnauthorizedAccessException)
            {
                string? editor = page == "clients" ? form["previous-name"].ToString() : null;
                return Html(Dashboard.Page(page, runtime.State, recent, error.Message, true, null, probe, editor, null, queryFilter, runtime.HostMetrics),
                    error is ArgumentException ? 400 : 503);
            }
        });
    }

    private static Task<bool> SaveClient(ServiceState state, IFormCollection form, ResolverLogs.AuditActor actor)
    {
        string previous = form["previous-name"].ToString();
        bool remove = form["operation"] == "remove";
        ClientRegistration? replacement = null;
        if (!remove)
        {
            string serviceMode = form["service-mode"].ToString();
            ServicePolicy? policy = serviceMode == "custom" ? ReadServicePolicy(form) : null;
            if (serviceMode == "custom" && policy is null)
                throw new ArgumentException("Select a blocked service or switch service blocking off.");
            replacement = new ClientRegistration(form["name"].ToString().Trim(),
                form["addresses"].ToString().Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries),
                Values(form, "tag"), serviceMode == "inherit", policy, form["rules-mode"] == "bypass",
                form["safe-mode"] == "custom" ? Values(form, "provider") : null,
                string.IsNullOrWhiteSpace(form["dns-hostname"]) ? null : form["dns-hostname"].ToString().Trim().ToLowerInvariant());
        }

        return state.ApplyDashboardChange(edit =>
        {
            var all = new List<ClientRegistration>(edit.Clients ?? []);
            int index = all.FindIndex(client => client.Name == previous);
            if (index < 0 && (remove || previous.Length != 0))
                throw new ArgumentException("This client changed. Reload the dashboard and try again.");
            if (remove)
                all.RemoveAt(index);
            else if (index >= 0)
                all[index] = replacement!;
            else
                all.Add(replacement!);
            return edit with { Clients = all.ToArray() };
        }, actor);
    }

    private static Task<bool> SaveSettings(ServiceState state, IFormCollection form, ResolverLogs.AuditActor actor)
    {
        if (!uint.TryParse(form["ttl"], out uint ttl))
            throw new ArgumentException("Enter a valid TTL in seconds.");
        string upstream = form["upstream"].ToString().Trim();
        string[] fallbackUpstreams = form["fallbackUpstreams"].ToString().Split(
            ['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var blocking = new BlockingResponse.BlockingSettings(form["mode"].ToString(), ttl,
            form["ipv4"].ToString().Trim(), form["ipv6"].ToString().Trim());
        ServicePolicy? services = ReadServicePolicy(form);
        string[] providers = Values(form, "provider");
        return state.ApplyDashboardChange(edit => edit with { Upstream = upstream,
            FallbackUpstreams = fallbackUpstreams, LocalDomain = form["localDomain"].ToString(), Blocking = blocking,
            GlobalServicePolicy = services, SafeSearchProviders = providers,
            DisableIpv6 = form["disableIpv6"] == "true",
            NeverForwardPrivateReverseLookups = form["neverForwardPrivateReverseLookups"] == "true" }, actor);
    }

    private static ServicePolicy? ReadServicePolicy(IFormCollection form)
    {
        string[] services = Values(form, "service");
        if (services.Length == 0)
            return null;
        var pauses = new List<ServicePause>();
        for (int day = 0; day < 7; day++)
        {
            string value = form[$"pause-{day}"].ToString().Trim();
            if (value.Length == 0)
                continue;
            string[] range = value.Split('-', StringSplitOptions.TrimEntries);
            if (range.Length != 2 || !TryTime(range[0], out int start) || !TryTime(range[1], out int end) || start >= end)
                throw new ArgumentException("Enter a valid daily pause as HH:MM-HH:MM.");
            pauses.Add(new ServicePause(day, start, end));
        }
        return new ServicePolicy(services, form["timezone"].ToString().Trim(), pauses.ToArray());
    }

    private static bool TryTime(string value, out int minutes)
    {
        if (value == "24:00")
        {
            minutes = 1440;
            return true;
        }
        bool valid = TimeOnly.TryParseExact(value, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out TimeOnly time);
        minutes = time.Hour * 60 + time.Minute;
        return valid;
    }

    private static string[] Values(IFormCollection form, string field) =>
        form[field].Where(static value => value is not null).Select(static value => value!).ToArray();

    private static IResult Redirect(string page, string status) => Results.Redirect($"/dashboard/{page}?status={status}");
    private static IResult Html(string markup, int status) => Results.Content(markup, "text/html; charset=utf-8", statusCode: status);
}
