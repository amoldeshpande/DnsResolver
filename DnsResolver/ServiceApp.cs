using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.RateLimiting;

internal static class ServiceApp
{
    internal sealed record Settings(string[] DnsAddresses, int DnsPort, int Workers, string AdminAddress);
    internal sealed record Credentials(string? Code, string? Password);
    internal sealed record SetupStatus(bool NeedsSetup);
    internal sealed record ConfigStatus(ServiceState.Edit Settings, ServiceState.Status Status, string[] SupportedTags,
        string[] SupportedServices, int FilteringPauseSeconds, LocalRewrites.Entry[] Rewrites, FilterLists.Row[] Lists,
        FilterLists.Row[] SafeBrowsing, bool ListsBusy, string? ListError, int ListRefreshHours);
    internal sealed record FilteringPause(int Seconds);
    internal sealed record QueryStatus(RecentQueries.Query[] Queries, long Dropped);
    internal const string Cookie = "dns_session";

    public static void Run(string directory, CancellationToken stop, bool windowsService)
    {
        ResolverLogs? logs = null;
        try
        {
            logs = new ResolverLogs(directory);
            logs.WriteTrace(TraceLevel.Information, "Administration", "Resolver startup began",
                $"Data directory: {Path.GetFullPath(directory)}; service mode: {windowsService}.");
            RunService(directory, stop, windowsService, logs);
        }
        catch (Exception error)
        {
            if (logs is null)
                WriteBootstrapFailure(directory, error);
            throw;
        }
        finally { logs?.Dispose(); }
    }

    private static void RunService(string directory, CancellationToken stop, bool windowsService, ResolverLogs logs)
    {
        string stage = "create the data directory";
        try
        {
            Directory.CreateDirectory(directory);
            stage = "load listener settings";
            string settingsPath = Path.Combine(directory, "listeners.json");
            if (!File.Exists(settingsPath))
                ServiceState.AtomicWrite(settingsPath, JsonSerializer.Serialize(
                    new Settings(["127.0.0.1", "::1"], 1053, 8, "127.0.0.1:18053"),
                    DiskJson.Default.Settings));
            var settings = JsonSerializer.Deserialize(File.ReadAllText(settingsPath), DiskJson.Default.Settings)
                ?? throw new IOException("Invalid listeners.json.");
            var admin = IPEndPoint.Parse(settings.AdminAddress);
            if (settings.Workers is < 1 or > 64 || settings.DnsPort is < 1 or > 65535 ||
                settings.DnsAddresses.Length is < 1 or > 8 || admin.Port == 0 ||
                admin.Port == settings.DnsPort)
                throw new ArgumentException("Invalid listener address, port, or worker count.");

            IPAddress[] addresses = settings.DnsAddresses.Select(IPAddress.Parse).Distinct().ToArray();
            if (addresses.Any(address => address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) ||
                admin.Address.Equals(IPAddress.Any) || admin.Address.Equals(IPAddress.IPv6Any))
                throw new ArgumentException("Use explicit DNS and administration addresses.");
            logs.WriteTrace(TraceLevel.Information, "Administration", "Listener settings loaded",
                $"DNS: {string.Join(", ", addresses)}:{settings.DnsPort}; HTTP administration: {admin}; workers: {settings.Workers}.");

            stage = "initialize resolver state, SQLite statistics, and DNS listeners";
            using var runtime = new ResolverRuntime(directory, addresses, settings, logs);
            RecentQueries recent = runtime.Recent;
            var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
            {
                Args = [], ContentRootPath = AppContext.BaseDirectory
            });
            if (windowsService)
            {
                builder.Services.AddWindowsService(options => options.ServiceName = "adguard");
                builder.Logging.ClearProviders();
            }
            builder.Services.AddHostedService(_ => runtime);
            builder.WebHost.ConfigureKestrel(options =>
            {
                options.Listen(admin);
                options.Limits.MaxRequestBodySize = 1024 * 1024;
            });
            builder.Services.AddRateLimiter(options =>
            {
                options.RejectionStatusCode = 429;
                options.AddFixedWindowLimiter("signin", limiter =>
                {
                    limiter.PermitLimit = 10;
                    limiter.Window = TimeSpan.FromMinutes(1);
                    limiter.QueueLimit = 0;
                });
            });
            builder.Services.ConfigureHttpJsonOptions(options =>
                options.SerializerOptions.TypeInfoResolverChain.Insert(0, AdminJson.Default));
            var app = builder.Build();
            string computerHostname = Dns.GetHostName().TrimEnd('.');
            string computerShortName = computerHostname.Split('.')[0];
            try
            {
                app.Use(async (context, next) =>
                {
                    context.Response.Headers.CacheControl = "no-store";
                    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
                    context.Response.Headers["X-Frame-Options"] = "DENY";
                    string hostname = context.Request.Host.Host.Trim('[', ']');
                    bool addressMatches = IPAddress.TryParse(hostname, out IPAddress? host) && host.Equals(admin.Address);
                    string dnsName = hostname.EndsWith('.') ? hostname[..^1] : hostname;
                    bool nameMatches = dnsName.Equals(computerHostname, StringComparison.OrdinalIgnoreCase) ||
                        dnsName.Equals(computerShortName, StringComparison.OrdinalIgnoreCase) ||
                        runtime.State.Resolver.IsClientDnsHostname(dnsName);
                    if ((!addressMatches && !nameMatches) || (context.Request.Host.Port ?? 80) != admin.Port)
                    {
                        context.Response.StatusCode = 400;
                        return;
                    }
                    bool dashboardForm = context.Request.Path.StartsWithSegments("/dashboard") &&
                        context.Request.HasFormContentType &&
                        context.Request.Headers.Origin == $"{context.Request.Scheme}://{context.Request.Host}";
                    if (context.Request.Method == "POST" && context.Request.Headers["X-Dns-Admin"] != "1" && !dashboardForm)
                    {
                        context.Response.StatusCode = 403;
                        return;
                    }
                    await next();
                });
                app.UseRateLimiter();
                DashboardRoutes.Map(app, runtime, recent);
                app.MapGet("/api/setup", () => Results.Ok(new SetupStatus(runtime.State.NeedsSetup)));
                app.MapPost("/api/setup", (HttpContext context, Credentials request) =>
                    SignIn(context, runtime.State, request, true)).RequireRateLimiting("signin");
                app.MapPost("/api/login", (HttpContext context, Credentials request) =>
                    SignIn(context, runtime.State, request, false)).RequireRateLimiting("signin");
                app.MapPost("/api/logout", (HttpContext context) =>
                {
                    if (!runtime.State.Authorize(context.Request.Cookies[Cookie], true, false))
                        return Results.Unauthorized();
                    context.Response.Cookies.Delete(Cookie);
                    return Results.NoContent();
                });
                app.MapGet("/api/config", (HttpContext context) =>
                    Valid(context, runtime.State) ? Results.Ok(new ConfigStatus(runtime.State.Settings, runtime.State.UpdateStatus, ClientTags.Supported,
                        ServiceCatalog.Supported, runtime.State.Resolver.FilteringPauseSeconds, runtime.State.Rewrites,
                        runtime.State.Lists, runtime.State.SafeBrowsing,
                        runtime.State.ListsBusy, runtime.State.ListError, runtime.State.ListRefreshHours)) :
                        Results.Unauthorized());
                app.MapPost("/api/config", (HttpContext context, ServiceState.Edit edit) =>
                {
                    if (!Valid(context, runtime.State))
                        return Results.Unauthorized();
                    try
                    {
                        return runtime.State.Schedule(edit, ResolverLogs.AuditActor.From(context)) ? Results.Accepted() : Results.Conflict("An update is already queued.");
                    }
                    catch (ArgumentException error)
                    {
                        return Results.BadRequest(error.Message);
                    }
                });
                app.MapPost("/api/filtering-pause", (HttpContext context, FilteringPause request) =>
                {
                    if (!Valid(context, runtime.State))
                        return Results.Unauthorized();
                    if (request.Seconds is < 0 or > 300)
                        return Results.BadRequest("Use 0 to resume filtering or 1 to 300 seconds to pause.");
                    runtime.State.SetFilteringPause(request.Seconds, ResolverLogs.AuditActor.From(context));
                    return Results.NoContent();
                });
                app.MapPost("/api/rewrites", (HttpContext context, LocalRewrites.Change change) =>
                {
                    if (!Valid(context, runtime.State))
                        return Results.Unauthorized();
                    try
                    {
                        return runtime.State.ChangeRewrite(change, ResolverLogs.AuditActor.From(context))
                            ? Results.Ok(runtime.State.Rewrites)
                            : Results.Conflict("This rewrite changed. Reload the dashboard and try again.");
                    }
                    catch (ArgumentException error)
                    {
                        return Results.BadRequest(error.Message);
                    }
                });
                app.MapGet("/api/filter-lists/log", (HttpContext context) =>
                    Valid(context, runtime.State) ? Results.Text(runtime.State.ReadListErrorLog()) : Results.Unauthorized());
                app.MapPost("/api/filter-lists/schedule", (HttpContext context, FilterLists.RefreshSchedule schedule) =>
                {
                    if (!Valid(context, runtime.State))
                        return Results.Unauthorized();
                    if (schedule.Hours is < 0 or > 168)
                        return Results.BadRequest("Use 0 to turn off automatic refresh or enter 1 to 168 hours.");
                    runtime.State.SetListRefreshHours(schedule.Hours, ResolverLogs.AuditActor.From(context));
                    return Results.NoContent();
                });
                app.MapPost("/api/filter-lists", (HttpContext context, FilterLists.ListChange change) =>
                {
                    if (!Valid(context, runtime.State))
                        return Results.Unauthorized();
                    try
                    {
                        return runtime.State.ScheduleListChange(change, ResolverLogs.AuditActor.From(context)) ? Results.Accepted() : Results.Conflict("An update is already queued.");
                    }
                    catch (ArgumentException error)
                    {
                        return Results.BadRequest(error.Message);
                    }
                });
                app.MapPost("/api/safe-browsing", (HttpContext context, FilterLists.SafeBrowsingChange change) =>
                {
                    if (!Valid(context, runtime.State))
                        return Results.Unauthorized();
                    try
                    {
                        return runtime.State.ScheduleSafeBrowsingChange(change, ResolverLogs.AuditActor.From(context))
                            ? Results.Accepted() : Results.Conflict("An update is already queued.");
                    }
                    catch (ArgumentException error)
                    {
                        return Results.BadRequest(error.Message);
                    }
                });
                app.MapGet("/api/queries", (HttpContext context) =>
                    Valid(context, runtime.State) ? Results.Ok(new QueryStatus(recent.Read(), recent.Dropped)) :
                        Results.Unauthorized());
                app.MapPost("/api/domain-check", (HttpContext context, DomainCheck.Request request) =>
                {
                    if (!Valid(context, runtime.State))
                        return Results.Unauthorized();
                    try
                    {
                        return Results.Ok(DomainCheck.Run(runtime.State.Resolver, request,
                            context.Connection.RemoteIpAddress ?? IPAddress.Loopback, recent));
                    }
                    catch (ArgumentException error)
                    {
                        return Results.BadRequest(error.Message);
                    }
                });
    
                stage = "start DNS and HTTP listeners";
                app.StartAsync(stop).GetAwaiter().GetResult();
                logs.WriteTrace(TraceLevel.Information, "Administration", "Resolver started",
                    $"DNS listener ready on {string.Join(", ", addresses)}:{settings.DnsPort}; HTTP administration ready on {admin}.");
                stage = "run until shutdown";
                app.WaitForShutdownAsync(stop).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) when (app.Lifetime.ApplicationStopping.IsCancellationRequested || stop.IsCancellationRequested)
            {
            }
            finally
            {
                app.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
        }
        catch (Exception error)
        {
            logs.WriteTrace(TraceLevel.Error, "Administration", "Resolver startup or runtime failed",
                $"Stage: {stage}.{Environment.NewLine}{error}");
            throw;
        }
    }

    private static void WriteBootstrapFailure(string directory, Exception error)
    {
        try
        {
            Directory.CreateDirectory(directory);
            string path = Path.Combine(directory, "startup-error.txt");
            File.AppendAllText(path,
                $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz} | Startup failed before the service logger was ready.{Environment.NewLine}{error}{Environment.NewLine}{Environment.NewLine}");
        }
        catch (Exception writeError) when (writeError is IOException or UnauthorizedAccessException or ArgumentException)
        {
        }
    }

    internal static bool Valid(HttpContext context, ServiceState state) => Valid(context, state, true);

    internal static bool Valid(HttpContext context, ServiceState state, bool touchSession)
    {
        string? session = context.Request.Cookies[Cookie];
        if (!state.Authorize(session, false, touchSession))
            return false;
        if (touchSession)
            SetSession(context, session!);
        return true;
    }

    private static IResult SignIn(HttpContext context, ServiceState state, Credentials request, bool initialize)
    {
        string? session = state.SignIn(request.Code, request.Password, initialize, ResolverLogs.AuditActor.From(context));
        if (session is null)
            return Results.Unauthorized();
        SetSession(context, session);
        return Results.NoContent();
    }

    internal static void SetSession(HttpContext context, string session)
    {
        context.Response.Cookies.Append(Cookie, session, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Strict,
            Path = "/",
            MaxAge = ServiceState.AdminSessionIdleTimeout
        });
    }
}


