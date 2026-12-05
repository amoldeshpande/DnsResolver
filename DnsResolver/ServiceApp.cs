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
        bool ListsBusy, string? ListError, int ListRefreshHours);
    internal sealed record FilteringPause(int Seconds);
    internal sealed record QueryStatus(RecentQueries.Query[] Queries, long Dropped);
    internal const string Cookie = "dns_session";

    public static void Run(string directory, CancellationToken stop, Action ready)
    {
        Directory.CreateDirectory(directory);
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

        using var state = new ServiceState(directory, addresses, settings.DnsPort);
        var recent = new RecentQueries(1000);
        using var dns = new DnsServer(state.Resolver, addresses,
            settings.DnsPort, settings.Workers, recent, true);
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            Args = [], ContentRootPath = AppContext.BaseDirectory
        });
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
        try
        {
            app.Use(async (context, next) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                context.Response.Headers["X-Content-Type-Options"] = "nosniff";
                context.Response.Headers["X-Frame-Options"] = "DENY";
                if (!IPAddress.TryParse(context.Request.Host.Host.Trim('[', ']'), out IPAddress? host) ||
                    !host.Equals(admin.Address) || (context.Request.Host.Port ?? 80) != admin.Port)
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
            DashboardRoutes.Map(app, state, recent);
            app.MapGet("/api/setup", () => Results.Ok(new SetupStatus(state.NeedsSetup)));
            app.MapPost("/api/setup", (HttpContext context, Credentials request) =>
                SignIn(context, state, request, true)).RequireRateLimiting("signin");
            app.MapPost("/api/login", (HttpContext context, Credentials request) =>
                SignIn(context, state, request, false)).RequireRateLimiting("signin");
            app.MapPost("/api/logout", (HttpContext context) =>
            {
                if (!state.Authorize(context.Request.Cookies[Cookie], true))
                    return Results.Unauthorized();
                context.Response.Cookies.Delete(Cookie);
                return Results.NoContent();
            });
            app.MapGet("/api/config", (HttpContext context) =>
                Valid(context, state) ? Results.Ok(new ConfigStatus(state.Settings, state.UpdateStatus, ClientTags.Supported,
                    ServiceCatalog.Supported, state.Resolver.FilteringPauseSeconds, state.Rewrites,
                    state.Lists, state.ListsBusy, state.ListError, state.ListRefreshHours)) :
                    Results.Unauthorized());
            app.MapPost("/api/config", (HttpContext context, ServiceState.Edit edit) =>
            {
                if (!Valid(context, state))
                    return Results.Unauthorized();
                try
                {
                    return state.Schedule(edit) ? Results.Accepted() : Results.Conflict("An update is already queued.");
                }
                catch (ArgumentException error)
                {
                    return Results.BadRequest(error.Message);
                }
            });
            app.MapPost("/api/filtering-pause", (HttpContext context, FilteringPause request) =>
            {
                if (!Valid(context, state))
                    return Results.Unauthorized();
                if (request.Seconds is < 0 or > 300)
                    return Results.BadRequest("Use 0 to resume filtering or 1 to 300 seconds to pause.");
                state.Resolver.SetFilteringPause(request.Seconds);
                return Results.NoContent();
            });
            app.MapPost("/api/rewrites", (HttpContext context, LocalRewrites.Change change) =>
            {
                if (!Valid(context, state))
                    return Results.Unauthorized();
                try
                {
                    return state.ChangeRewrite(change)
                        ? Results.Ok(state.Rewrites)
                        : Results.Conflict("This rewrite changed. Reload the dashboard and try again.");
                }
                catch (ArgumentException error)
                {
                    return Results.BadRequest(error.Message);
                }
            });
            app.MapGet("/api/filter-lists/log", (HttpContext context) =>
                Valid(context, state) ? Results.Text(state.ReadListErrorLog()) : Results.Unauthorized());
            app.MapPost("/api/filter-lists/schedule", (HttpContext context, FilterLists.RefreshSchedule schedule) =>
            {
                if (!Valid(context, state))
                    return Results.Unauthorized();
                if (schedule.Hours is < 0 or > 168)
                    return Results.BadRequest("Use 0 to turn off automatic refresh or enter 1 to 168 hours.");
                state.SetListRefreshHours(schedule.Hours);
                return Results.NoContent();
            });
            app.MapPost("/api/filter-lists", (HttpContext context, FilterLists.ListChange change) =>
            {
                if (!Valid(context, state))
                    return Results.Unauthorized();
                try
                {
                    return state.ScheduleListChange(change) ? Results.Accepted() : Results.Conflict("An update is already queued.");
                }
                catch (ArgumentException error)
                {
                    return Results.BadRequest(error.Message);
                }
            });
            app.MapGet("/api/queries", (HttpContext context) =>
                Valid(context, state) ? Results.Ok(new QueryStatus(recent.Read(), recent.Dropped)) :
                    Results.Unauthorized());
            app.MapPost("/api/domain-check", (HttpContext context, DomainCheck.Request request) =>
            {
                if (!Valid(context, state))
                    return Results.Unauthorized();
                try
                {
                    return Results.Ok(DomainCheck.Run(state.Resolver, request,
                        context.Connection.RemoteIpAddress ?? IPAddress.Loopback, recent));
                }
                catch (ArgumentException error)
                {
                    return Results.BadRequest(error.Message);
                }
            });

            app.StartAsync(stop).GetAwaiter().GetResult();
            ready();
            app.WaitForShutdownAsync(stop).GetAwaiter().GetResult();
        }
        finally
        {
            app.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    internal static bool Valid(HttpContext context, ServiceState state) =>
        state.Authorize(context.Request.Cookies[Cookie], false);

    private static IResult SignIn(HttpContext context, ServiceState state, Credentials request, bool initialize)
    {
        string? session = state.SignIn(request.Code, request.Password, initialize);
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
            MaxAge = TimeSpan.FromHours(8)
        });
    }
}


