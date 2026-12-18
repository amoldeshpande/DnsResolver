using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal sealed class ServiceState : IDisposable
{
    internal sealed record Edit(string Upstream, string[]? FallbackUpstreams, string CustomRules, string? LocalDomain,
        ClientRegistration[]? Clients,
        ServicePolicy? GlobalServicePolicy, BlockingResponse.BlockingSettings? Blocking, string[]? SafeSearchProviders,
        bool DisableIpv6, bool NeverForwardPrivateReverseLookups);
    internal sealed record Data(Edit Settings, string? Salt, string? Password, LocalRewrites.Entry[]? Rewrites,
        FilterLists.StoredList[]? Lists, FilterLists.StoredList[]? SafeBrowsingLists, int ListRefreshHours,
        bool QueryLogging, int LogRetentionDays, int StatisticsRetentionDays, string[]? ExcludedLogDomains,
        TraceLevels? Diagnostics);
    internal sealed record Status(string Message, int Rules, int Unsupported);

    internal const string SafeBrowsingUrl = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.medium.txt";
    internal static readonly TimeSpan AdminSessionIdleTimeout = TimeSpan.FromMinutes(5);

    private readonly string path;
    private readonly string setupPath;
    private readonly string listErrorPath;
    private readonly string subscriptionDirectory;
    private readonly IPAddress[] dnsAddresses;
    private readonly int dnsPort;
    private readonly object gate = new();
    private readonly BlockingCollection<Action> jobs = new(1);
    private readonly CancellationTokenSource stop = new();
    private readonly Thread worker;
    private readonly Timer refreshTimer;
    private static readonly TimeSpan RefreshPoll = TimeSpan.FromMinutes(1);
    private readonly HttpClient client;
    private readonly bool ownsClient;
    private readonly RecentQueries recent;
    private Data data;
    private Status status;
    private int listsBusy;
    private string? listError;
    private string? setup;
    private readonly Dictionary<string, DateTimeOffset> sessions = new(StringComparer.Ordinal);

    public ServiceState(string directory, IPAddress[] dnsAddresses, int dnsPort, ResolverLogs logs,
        RecentQueries recent)
        : this(directory, dnsAddresses, dnsPort, logs, recent,
            new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
                { Timeout = TimeSpan.FromSeconds(15) }, true)
    {
    }

    internal ServiceState(string directory, IPAddress[] dnsAddresses, int dnsPort, ResolverLogs logs,
        RecentQueries recent, HttpClient client, bool ownsClient)
    {
        Logs = logs;
        this.recent = recent;
        this.client = client;
        this.ownsClient = ownsClient;
        this.dnsAddresses = dnsAddresses;
        this.dnsPort = dnsPort;
        path = Path.Combine(directory, "state.json");
        subscriptionDirectory = Path.Combine(directory, "subscriptions");
        setupPath = Path.Combine(directory, "setup-code.txt");
        listErrorPath = Path.Combine(directory, "filter-list-error.log");
        data = File.Exists(path)
            ? JsonSerializer.Deserialize(File.ReadAllText(path), DiskJson.Default.Data) ?? throw new IOException("Invalid state.json.")
            : new Data(new Edit("1.1.1.1:53", [], "", null, [], null, BlockingResponse.DefaultSettings, null, false, false), null, null, null,
                [], [NewSafeBrowsingList()], 0, false, 14, 30, [], TraceLevels.Defaults);
        Directory.CreateDirectory(subscriptionDirectory);
        bool migrated = FilterLists.MigrateRules(data.Lists ?? [], subscriptionDirectory) |
            FilterLists.MigrateRules(data.SafeBrowsingLists ?? [], subscriptionDirectory);
        data = data with { ExcludedLogDomains = data.ExcludedLogDomains ?? [] };
        data = data with { SafeBrowsingLists = data.SafeBrowsingLists ?? [NewSafeBrowsingList()] };
        FilterLists.Cleanup(subscriptionDirectory, data.Lists ?? [], data.SafeBrowsingLists);
        ClientRegistration[] registrations = data.Settings.Clients ?? [];
        data = data with { Settings = data.Settings with
            { Clients = registrations, Blocking = data.Settings.Blocking ?? BlockingResponse.DefaultSettings,
                FallbackUpstreams = data.Settings.FallbackUpstreams ?? [] } };
        Logs.QueryEnabled = data.QueryLogging;
        Logs.RetentionDays = data.LogRetentionDays is >= 1 and <= 365 ? data.LogRetentionDays : 14;
        Logs.Statistics.RetentionDays = data.StatisticsRetentionDays > 0 ? data.StatisticsRetentionDays : 30;
        TraceLevels diagnostics = data.Diagnostics ?? TraceLevels.Defaults;
        data = data with { Diagnostics = diagnostics };
        if (migrated)
            Save(data);
        Logs.TraceLevels = diagnostics;
        recent.SetExcludedDomains(data.ExcludedLogDomains);
        var filter = Compile(data.Settings.CustomRules, data.Lists ?? [], data.SafeBrowsingLists ?? [], subscriptionDirectory,
            new NamedClients(registrations, data.Settings.GlobalServicePolicy, data.Settings.SafeSearchProviders));
        Resolver = new Resolver(filter, ParseUpstreams(data.Settings, [], false),
            new BlockingResponse(data.Settings.Blocking!), TimeProvider.System, data.Settings.DisableIpv6,
            data.Settings.NeverForwardPrivateReverseLookups);
        Resolver.SetTraceLogs(logs);
        Resolver.UpdateClientDnsRecords(new ClientDnsRecords(registrations, data.Rewrites ?? [], data.Settings.LocalDomain));
        if (data.Rewrites is { Length: > 0 } rewrites)
            Resolver.UpdateLocalRewrites(new LocalRewrites(rewrites));
        status = FilterStatus("Ready", filter);
        if (data.Password is null)
        {
            setup = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            AtomicWrite(setupPath, setup);
        }
        else if (File.Exists(setupPath))
            File.Delete(setupPath);

        worker = new Thread(Work) { IsBackground = true };
        worker.Start();
        refreshTimer = new Timer(_ => QueueDueListRefresh(), null,
            ListRefreshHours > 0 ? TimeSpan.Zero : Timeout.InfiniteTimeSpan, RefreshPoll);
        int firstUnfetchedSafeList = Array.FindIndex(data.SafeBrowsingLists ?? [],
            static entry => entry.Enabled && entry.Updated is null);
        if (firstUnfetchedSafeList >= 0)
            ScheduleSafeBrowsingChange(new FilterLists.SafeBrowsingChange("refresh",
                data.SafeBrowsingLists![firstUnfetchedSafeList].Id, null), ResolverLogs.AuditActor.Scheduler);
    }

    public ResolverLogs Logs { get; }
    public Resolver Resolver { get; }
    public bool NeedsSetup => Volatile.Read(ref data).Password is null;
    public Edit Settings => Volatile.Read(ref data).Settings;
    public LocalRewrites.Entry[] Rewrites => Volatile.Read(ref data).Rewrites ?? [];
    public FilterLists.Row[] Lists => FilterLists.Rows(Volatile.Read(ref data).Lists ?? []);
    public FilterLists.Row[] SafeBrowsing => FilterLists.Rows(Volatile.Read(ref data).SafeBrowsingLists ?? []);
    public bool ListsBusy => Volatile.Read(ref listsBusy) != 0;
    public string? ListError => Volatile.Read(ref listError);
    public int ListRefreshHours => Volatile.Read(ref data).ListRefreshHours;
    public string[] ExcludedLogDomains => Volatile.Read(ref data).ExcludedLogDomains ?? [];

    public void SetQueryLogging(bool enabled, ResolverLogs.AuditActor actor)
    {
        lock (gate)
        {
            Logs.Change(actor, "DNS query disk logging", $"{data.QueryLogging} -> {enabled}", () =>
            {
                Save(data with { QueryLogging = enabled });
                Logs.QueryEnabled = enabled;
            });
        }
    }

    public void SetLogRetention(int days, ResolverLogs.AuditActor actor)
    {
        if (days is < 1 or > 365)
            throw new ArgumentException("Enter a log retention period from 1 to 365 days.");
        lock (gate)
        {
            Logs.Change(actor, "Log retention", $"{Logs.RetentionDays} -> {days} days", () =>
            {
                Save(data with { LogRetentionDays = days });
                Logs.RetentionDays = days;
            });
        }
    }

    public void SetStatisticsRetention(int days, ResolverLogs.AuditActor actor)
    {
        if (days < 1)
            throw new ArgumentException("Enter a statistics retention period of at least 1 day.");
        lock (gate)
        {
            Logs.Change(actor, "Dashboard statistics retention",
                $"{Logs.Statistics.RetentionDays} -> {days} days", () =>
                {
                    Save(data with { StatisticsRetentionDays = days });
                    Logs.Statistics.RetentionDays = days;
                });
        }
    }

    public void SetDiagnosticLevels(TraceLevels levels, ResolverLogs.AuditActor actor)
    {
        if (!levels.IsValid())
            throw new ArgumentException("Choose a valid diagnostic logging level for every area.");
        lock (gate)
        {
            TraceLevels previous = Logs.TraceLevels;
            string detail = $"Default {previous.Default} -> {levels.Default}; resolver {LevelText(previous.Resolver)} -> {LevelText(levels.Resolver)}; " +
                $"upstream {LevelText(previous.Upstream)} -> {LevelText(levels.Upstream)}; filtering {LevelText(previous.Filtering)} -> {LevelText(levels.Filtering)}; " +
                $"host metrics {LevelText(previous.HostMetrics)} -> {LevelText(levels.HostMetrics)}; administration {LevelText(previous.Admin)} -> {LevelText(levels.Admin)}; " +
                $"storage {LevelText(previous.Storage)} -> {LevelText(levels.Storage)}";
            Logs.Change(actor, "Diagnostic logging levels", detail, () =>
            {
                Save(data with { Diagnostics = levels });
                Logs.TraceLevels = levels;
            });
        }
    }

    private static string LevelText(string? level) => string.IsNullOrEmpty(level) ? "Default" : level;

    public void SetLogExclusions(string text, ResolverLogs.AuditActor actor)
    {
        string[] domains = text.Split(['\r', '\n'],
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(static domain => (domain.EndsWith('.') ? domain[..^1] : domain).ToLowerInvariant())
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (domains.Any(static domain => !DomainFilter.IsDomain(domain) || IPAddress.TryParse(domain, out _)))
            throw new ArgumentException("Enter one valid hostname per line. Wildcards and IP addresses are not supported.");
        lock (gate)
        {
            Logs.Change(actor, "DNS query logging exclusions", $"{domains.Length} hostname(s) configured", () =>
            {
                Save(data with { ExcludedLogDomains = domains });
                recent.SetExcludedDomains(domains);
            });
        }
    }

    public void SetFilteringPause(int seconds, ResolverLogs.AuditActor actor)
    {
        lock (gate)
            Logs.Change(actor, "Filtering pause", $"{Resolver.FilteringPauseSeconds} -> {seconds} seconds",
                () => Resolver.SetFilteringPause(seconds));
    }

    private static string RewriteText(LocalRewrites.Entry? entry) =>
        entry is null ? "None" : $"{entry.Hostname} -> {entry.Destination}";

    private static string DescribeChanges(Edit before, Edit after)
    {
        var changes = new List<string>();
        if (before.Upstream != after.Upstream)
            changes.Add($"Upstream {before.Upstream} -> {after.Upstream}");
        if (!(before.FallbackUpstreams ?? []).SequenceEqual(after.FallbackUpstreams ?? [], StringComparer.Ordinal))
            changes.Add("Fallback DNS servers changed");
        if (before.Blocking != after.Blocking)
            changes.Add($"Blocking {before.Blocking} -> {after.Blocking}");
        if (before.DisableIpv6 != after.DisableIpv6)
            changes.Add($"IPv6 DNS answers {(after.DisableIpv6 ? "disabled" : "enabled")}");
        if (before.NeverForwardPrivateReverseLookups != after.NeverForwardPrivateReverseLookups)
            changes.Add($"Private reverse lookup forwarding {(after.NeverForwardPrivateReverseLookups ? "disabled" : "enabled")}");
        string previousLocalDomain = before.LocalDomain ?? "";
        string updatedLocalDomain = after.LocalDomain ?? "";
        if (!string.Equals(previousLocalDomain, updatedLocalDomain, StringComparison.OrdinalIgnoreCase))
            changes.Add($"Local DNS domain {(previousLocalDomain.Length == 0 ? "none" : previousLocalDomain)} -> " +
                (updatedLocalDomain.Length == 0 ? "none" : updatedLocalDomain));
        if (before.CustomRules != after.CustomRules)
        {
            var oldRules = FilterLists.Lines(before.CustomRules).ToHashSet(StringComparer.Ordinal);
            var newRules = FilterLists.Lines(after.CustomRules).ToHashSet(StringComparer.Ordinal);
            changes.Add($"Custom rules: {newRules.Count(rule => !oldRules.Contains(rule))} added, " +
                $"{oldRules.Count(rule => !newRules.Contains(rule))} removed");
        }
        if (!(before.SafeSearchProviders ?? []).SequenceEqual(after.SafeSearchProviders ?? []))
            changes.Add($"Safe Search: {string.Join(", ", before.SafeSearchProviders ?? [])} -> {string.Join(", ", after.SafeSearchProviders ?? [])}");
        if (!SamePolicy(before.GlobalServicePolicy, after.GlobalServicePolicy))
            changes.Add($"Network service blocking: {PolicyText(before.GlobalServicePolicy)} -> {PolicyText(after.GlobalServicePolicy)}");
        var clients = (before.Clients ?? []).ToDictionary(static client => client.Name, StringComparer.Ordinal);
        foreach (ClientRegistration client in after.Clients ?? [])
        {
            if (!clients.Remove(client.Name, out ClientRegistration? old))
                changes.Add("Client added: " + client.Name);
            else if (!old.Addresses.SequenceEqual(client.Addresses) ||
                !(old.Tags ?? []).SequenceEqual(client.Tags ?? []) ||
                old.UseGlobalServices != client.UseGlobalServices ||
                old.BypassFilterRules != client.BypassFilterRules ||
                (old.SafeSearchProviders is null) != (client.SafeSearchProviders is null) ||
                !(old.SafeSearchProviders ?? []).SequenceEqual(client.SafeSearchProviders ?? []) ||
                old.DnsHostname != client.DnsHostname ||
                !SamePolicy(old.ServicePolicy, client.ServicePolicy))
                changes.Add($"Client {client.Name}: {ClientText(old)} -> {ClientText(client)}");
        }
        foreach (string name in clients.Keys)
            changes.Add("Client removed: " + name);
        string summary = changes.Count == 0 ? "No setting values changed." : string.Join("; ", changes);
        return summary.Length <= 4096 ? summary : summary[..4093] + "...";
    }

    private static bool SamePolicy(ServicePolicy? left, ServicePolicy? right) =>
        ReferenceEquals(left, right) || (left is not null && right is not null &&
            left.TimeZone == right.TimeZone && left.Services.SequenceEqual(right.Services) && left.Pauses.SequenceEqual(right.Pauses));

    private static string PolicyText(ServicePolicy? policy) => policy is null ? "Off" :
        $"{string.Join(", ", policy.Services)} ({policy.TimeZone}; " +
        string.Join(", ", policy.Pauses.Select(static pause =>
            $"{(DayOfWeek)pause.Day} {pause.Start / 60:00}:{pause.Start % 60:00}-{pause.End / 60:00}:{pause.End % 60:00}")) + ")";

    private static string ClientText(ClientRegistration client) =>
        $"addresses {string.Join(", ", client.Addresses)}; DNS hostname {client.DnsHostname ?? "none"}; tags {string.Join(", ", client.Tags ?? [])}; " +
        $"rules {(client.BypassFilterRules ? "bypassed" : "inherited")}; " +
        $"services {(client.UseGlobalServices ? "inherited" : PolicyText(client.ServicePolicy))}; " +
        $"Safe Search {(client.SafeSearchProviders is null ? "inherited" : string.Join(", ", client.SafeSearchProviders))}";

    public void SetListRefreshHours(int hours, ResolverLogs.AuditActor actor)
    {
        lock (gate)
        {
            Logs.Change(actor, "List refresh interval", $"{data.ListRefreshHours} -> {hours} hours", () =>
            {
                Save(data with { ListRefreshHours = hours });
                refreshTimer.Change(hours > 0 ? TimeSpan.Zero : Timeout.InfiniteTimeSpan, RefreshPoll);
            });
        }
    }

    private void QueueDueListRefresh()
    {
        if (stop.IsCancellationRequested || Interlocked.CompareExchange(ref listsBusy, 1, 0) != 0)
            return;
        bool queued = false;
        try
        {
            Data current = Volatile.Read(ref data);
            if (current.ListRefreshHours is < 1 or > 168)
                return;
            DateTimeOffset now = DateTimeOffset.UtcNow;
            FilterLists.StoredList[] entries = current.Lists ?? [];
            int index = Array.FindIndex(entries, entry => FilterLists.IsDue(entry, current.ListRefreshHours, now));
            if (index < 0)
            {
                FilterLists.StoredList[] safeLists = current.SafeBrowsingLists ?? [];
                int safeIndex = Array.FindIndex(safeLists,
                    entry => FilterLists.IsDue(entry, current.ListRefreshHours, now));
                if (safeIndex < 0)
                    return;
                Guid safeId = safeLists[safeIndex].Id;
                queued = jobs.TryAdd(() => ApplySafeBrowsingChange("scheduled refresh", safeId, null,
                    ResolverLogs.AuditActor.Scheduler));
                return;
            }
            var snapshot = (FilterLists.StoredList[])entries.Clone();
            queued = jobs.TryAdd(() => ApplyListChange(snapshot, index, "scheduled refresh", ResolverLogs.AuditActor.Scheduler));
        }
        finally
        {
            if (!queued)
                Volatile.Write(ref listsBusy, 0);
        }
    }

    public string ReadListErrorLog()
    {
        lock (gate)
            return File.Exists(listErrorPath) ? File.ReadAllText(listErrorPath) : "";
    }

    public bool ChangeRewrite(LocalRewrites.Change change, ResolverLogs.AuditActor actor)
    {
        lock (gate)
        {
            var entries = new List<LocalRewrites.Entry>(Rewrites);
            int index = change.Before is null ? entries.Count : entries.IndexOf(change.Before);
            if (index < 0)
                return false;
            if (change.After is { } after)
            {
                if (string.IsNullOrWhiteSpace(after.Hostname) || string.IsNullOrWhiteSpace(after.Destination))
                    throw new ArgumentException("Enter a hostname and destination.");
                var entry = new LocalRewrites.Entry(after.Hostname.Trim().TrimEnd('.').ToLowerInvariant(),
                    after.Destination.Trim().TrimEnd('.').ToLowerInvariant());
                if (index == entries.Count)
                    entries.Add(entry);
                else
                    entries[index] = entry;
            }
            else if (index < entries.Count)
                entries.RemoveAt(index);
            else
                throw new ArgumentException("Select a rewrite to delete.");

            if (entries.Count > 1024)
                throw new ArgumentException("Use up to 1024 DNS rewrites.");
            LocalRewrites.Entry[] updated = entries.ToArray();
            var compiled = new LocalRewrites(updated);
            var clientDns = new ClientDnsRecords(Settings.Clients ?? [], updated, Settings.LocalDomain);
            Logs.Change(actor, "DNS rewrite", $"{RewriteText(change.Before)} -> {RewriteText(change.After)}", () =>
            {
                Save(data with { Rewrites = updated });
                Resolver.UpdateLocalRewrites(compiled);
                Resolver.UpdateClientDnsRecords(clientDns);
            });
            return true;
        }
    }
    public Status UpdateStatus => Volatile.Read(ref status);

    public string? SignIn(string? code, string? password, bool initialize, ResolverLogs.AuditActor actor)
    {
        if (password is null || password.Length is < 12 or > 256)
            return null;
        lock (gate)
        {
            if (initialize)
            {
                if (setup is null || code is null || code.Length != setup.Length ||
                    !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(code), Encoding.ASCII.GetBytes(setup)))
                    return null;

                byte[] salt = RandomNumberGenerator.GetBytes(16);
                var updated = data with
                {
                    Salt = Convert.ToHexString(salt),
                    Password = Convert.ToHexString(Derive(password, salt))
                };
                Logs.Change(actor, "Administrator setup", "Administrator account initialized.", () => Save(updated));
                setup = null;
                File.Delete(setupPath);
            }
            else if (data.Salt is null || data.Password is null ||
                !CryptographicOperations.FixedTimeEquals(Derive(password, Convert.FromHexString(data.Salt)),
                    Convert.FromHexString(data.Password)))
                return null;

            DateTimeOffset now = DateTimeOffset.UtcNow;
            foreach (var entry in sessions)
                if (entry.Value <= now)
                    sessions.Remove(entry.Key);
            byte[] token = RandomNumberGenerator.GetBytes(32);
            sessions.Add(Convert.ToHexString(SHA256.HashData(token)), now.Add(AdminSessionIdleTimeout));
            return Convert.ToHexString(token);
        }
    }

    public bool Authorize(string? token, bool logout, bool touchSession)
    {
        if (token is null || token.Length != 64)
            return false;
        byte[] supplied;
        try { supplied = Convert.FromHexString(token); }
        catch (FormatException) { return false; }
        string key = Convert.ToHexString(SHA256.HashData(supplied));
        lock (gate)
        {
            if (!sessions.TryGetValue(key, out DateTimeOffset expires))
                return false;
            DateTimeOffset now = DateTimeOffset.UtcNow;
            bool active = expires > now;
            if (logout || !active)
                sessions.Remove(key);
            else if (touchSession)
                sessions[key] = now.Add(AdminSessionIdleTimeout);
            return active;
        }
    }

    public bool Schedule(Edit edit, ResolverLogs.AuditActor actor)
    {
        var prepared = Prepare(edit);
        return jobs.TryAdd(() => ApplySettings(edit.Clients is null && !ReferenceEquals(prepared.Edit.Clients, Settings.Clients)
            ? Prepare(edit) : prepared, actor));
    }

    public async Task<bool> ApplyDashboardChange(Func<Edit, Edit> change, ResolverLogs.AuditActor actor)
    {
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!jobs.TryAdd(() =>
        {
            try
            {
                ApplySettings(Prepare(change(Settings)), actor);
                completion.SetResult();
            }
            catch (Exception error)
            {
                completion.SetException(error);
                throw;
            }
        }))
            return false;
        await completion.Task.WaitAsync(stop.Token).ConfigureAwait(false);
        return true;
    }

    private (Edit Edit, DnsUpstream[] Upstreams, NamedClients Clients, BlockingResponse Blocking) Prepare(Edit edit)
    {
        ArgumentNullException.ThrowIfNull(edit.CustomRules);
        DnsUpstream[] upstreams = ParseUpstreams(edit, Resolver.Upstreams, true);
        if (edit.CustomRules.Length > 262144)
            throw new ArgumentException("Use up to 256 KiB of custom rules.");
        edit = edit with { LocalDomain = ClientDnsRecords.NormalizeLocalDomain(edit.LocalDomain),
            Clients = edit.Clients ?? Settings.Clients ?? [],
            Blocking = edit.Blocking ?? Settings.Blocking ?? BlockingResponse.DefaultSettings };
        var clients = new NamedClients(edit.Clients, edit.GlobalServicePolicy, edit.SafeSearchProviders);
        _ = new ClientDnsRecords(edit.Clients, data.Rewrites ?? [], edit.LocalDomain);
        return (edit, upstreams, clients, new BlockingResponse(edit.Blocking));
    }

    private void ApplySettings((Edit Edit, DnsUpstream[] Upstreams, NamedClients Clients, BlockingResponse Blocking) prepared, ResolverLogs.AuditActor actor)
    {
        var (edit, upstreams, clients, blocking) = prepared;
        Volatile.Write(ref status, status with { Message = "Updating" });
        DomainFilter compiled = Compile(edit.CustomRules, data.Lists ?? [], data.SafeBrowsingLists ?? [], subscriptionDirectory, clients);
        var clientDns = new ClientDnsRecords(edit.Clients ?? [], data.Rewrites ?? [], edit.LocalDomain);
        lock (gate)
        {
            Logs.Change(actor, "Resolver settings", DescribeChanges(data.Settings, edit), () =>
            {
                Save(data with { Settings = edit });
                Resolver.Update(compiled, upstreams, blocking, edit.DisableIpv6, edit.NeverForwardPrivateReverseLookups);
                Resolver.UpdateClientDnsRecords(clientDns);
            });
        }
        Volatile.Write(ref status, FilterStatus("Applied", compiled));
    }

    public bool ScheduleListChange(FilterLists.ListChange change, ResolverLogs.AuditActor actor)
    {
        if (change.Action is not ("add" or "enable" or "disable" or "remove" or "refresh"))
            throw new ArgumentException("Select a valid list action.");
        if (Interlocked.CompareExchange(ref listsBusy, 1, 0) != 0)
            return false;
        bool queued = false;
        try
        {
            FilterLists.StoredList[] entries = (FilterLists.StoredList[])(Volatile.Read(ref data).Lists ?? []).Clone();
            int index = Array.FindIndex(entries, entry => entry.Id == change.Id);
            if (change.Action == "add")
            {
                if (!Uri.TryCreate(change.Url?.Trim(), UriKind.Absolute, out Uri? uri) || uri.Scheme != "https" ||
                    uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 || uri.AbsoluteUri.Length > 2048)
                    throw new ArgumentException("Enter an HTTPS list URL without credentials or a fragment.");
                if (entries.Any(entry => entry.Url == uri.AbsoluteUri && entry.Allowlist == change.Allowlist))
                    throw new ArgumentException("This filter list already exists.");
                index = entries.Length;
                entries = [.. entries, new FilterLists.StoredList(Guid.NewGuid(), uri.AbsoluteUri, change.Allowlist,
                    true, null, null, null, null, null)];
            }
            else if (index < 0)
                throw new ArgumentException("This filter list no longer exists.");
            Volatile.Write(ref listError, null);
            queued = jobs.TryAdd(() => ApplyListChange(entries, index, change.Action, actor));
            return queued;
        }
        finally
        {
            if (!queued)
                Volatile.Write(ref listsBusy, 0);
        }
    }

    public bool ScheduleSafeBrowsingChange(FilterLists.SafeBrowsingChange change, ResolverLogs.AuditActor actor)
    {
        if (change.Action is not ("add" or "enable" or "disable" or "remove" or "refresh"))
            throw new ArgumentException("Select a valid Safe Browsing action.");
        FilterLists.StoredList[] current = Volatile.Read(ref data).SafeBrowsingLists ?? [];
        if (change.Action == "add")
        {
            if (!Uri.TryCreate(change.Url?.Trim(), UriKind.Absolute, out Uri? uri) || uri.Scheme != "https" ||
                uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 || uri.AbsoluteUri.Length > 2048)
                throw new ArgumentException("Enter an HTTPS list URL without credentials or a fragment.");
            if (current.Any(entry => entry.Url == uri.AbsoluteUri))
                throw new ArgumentException("This Safe Browsing list already exists.");
        }
        else if (!current.Any(entry => entry.Id == change.Id))
            throw new ArgumentException("This Safe Browsing list no longer exists.");

        if (Interlocked.CompareExchange(ref listsBusy, 1, 0) != 0)
            return false;
        bool queued = false;
        try
        {
            Volatile.Write(ref listError, null);
            queued = jobs.TryAdd(() => ApplySafeBrowsingChange(change.Action, change.Id, change.Url, actor));
            return queued;
        }
        finally
        {
            if (!queued)
                Volatile.Write(ref listsBusy, 0);
        }
    }

    private void ApplySafeBrowsingChange(string action, Guid id, string? url, ResolverLogs.AuditActor actor)
    {
        try
        {
            FilterLists.StoredList[] entries = (FilterLists.StoredList[])(Volatile.Read(ref data).SafeBrowsingLists ?? []).Clone();
            int index = Array.FindIndex(entries, entry => entry.Id == id);
            if (action == "add")
            {
                Uri uri = new(url!, UriKind.Absolute);
                index = entries.Length;
                entries = [.. entries, new FilterLists.StoredList(Guid.NewGuid(), uri.AbsoluteUri, false,
                    true, null, null, null, null, null)];
            }
            else if (index < 0)
                throw new ArgumentException("This Safe Browsing list no longer exists.");

            Guid listId = entries[index].Id;
            string listHost = new Uri(entries[index].Url).Host;
            if (action == "remove")
                entries = [.. entries.AsSpan(0, index), .. entries.AsSpan(index + 1)];
            else if (action is "enable" or "disable")
                entries[index] = entries[index] with { Enabled = action == "enable" };
            if (action is "refresh" or "scheduled refresh" or "add" ||
                action == "enable" && entries[index].Updated is null)
            {
                if (action == "scheduled refresh" && !FilterLists.IsDue(entries[index], ListRefreshHours, DateTimeOffset.UtcNow))
                    return;
                entries[index] = FilterLists.Refresh(entries[index], client, stop.Token, subscriptionDirectory, out Exception? failure)
                    with { LastAttempt = DateTimeOffset.UtcNow };
                if (failure is not null && !stop.IsCancellationRequested)
                    WriteListRefreshFailure(entries[index], failure, "Safe Browsing");
            }

            Edit edit = Settings;
            DomainFilter compiled = Compile(edit.CustomRules, data.Lists ?? [], entries, subscriptionDirectory,
                new NamedClients(edit.Clients ?? [], edit.GlobalServicePolicy, edit.SafeSearchProviders));
            lock (gate)
            {
                string detail = $"Safe Browsing list {listId} ({listHost})";
                if (action is "refresh" or "scheduled refresh" or "add")
                    detail += entries[index].Error is null ? "; download succeeded" : "; download failed";
                Logs.Change(actor, "Safe Browsing " + action, detail, () =>
                {
                    Save(data with { SafeBrowsingLists = entries });
                    FilterLists.Cleanup(subscriptionDirectory, data.Lists ?? [], entries);
                    Resolver.Update(compiled, ParseUpstreams(edit, Resolver.Upstreams, true), new BlockingResponse(edit.Blocking!),
                        edit.DisableIpv6, edit.NeverForwardPrivateReverseLookups);
                });
            }
            Volatile.Write(ref status, FilterStatus("Applied", compiled));
        }
        catch (Exception error) when (error is IOException or ArgumentException or UnauthorizedAccessException)
        {
            Logs.Error("Safe Browsing update failed", error.Message);
            Volatile.Write(ref listError, error.Message);
        }
        finally
        {
            Volatile.Write(ref listsBusy, 0);
        }
    }

    private void WriteListRefreshFailure(FilterLists.StoredList entry, Exception failure, string label)
    {
        string host = new Uri(entry.Url).Host;
        Logs.Error(label + " refresh failed", $"{host}: {failure.GetType().Name}. {failure.InnerException?.Message ?? failure.Message}");
        string details = $"{DateTimeOffset.Now:O} {label} ({host}){Environment.NewLine}{failure}";
        try
        {
            lock (gate)
                AtomicWrite(listErrorPath, details);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Could not write {listErrorPath}: {error.Message}{Environment.NewLine}{details}");
        }
    }

    private void ApplyListChange(FilterLists.StoredList[] entries, int index, string action, ResolverLogs.AuditActor actor)
    {
        try
        {
            if (action == "scheduled refresh" && !FilterLists.IsDue(entries[index], ListRefreshHours, DateTimeOffset.UtcNow))
                return;
            if (action == "scheduled refresh")
                Volatile.Write(ref listError, null);
            Guid listId = entries[index].Id;
            string listHost = new Uri(entries[index].Url).Host;
            if (action == "remove")
                entries = [.. entries.AsSpan(0, index), .. entries.AsSpan(index + 1)];
            else if (action is "enable" or "disable")
                entries[index] = entries[index] with { Enabled = action == "enable" };
            else
            {
                entries[index] = FilterLists.Refresh(entries[index], client, stop.Token, subscriptionDirectory, out Exception? failure)
                    with { LastAttempt = DateTimeOffset.UtcNow };
                if (failure is not null && !stop.IsCancellationRequested)
                {
                    string target = new Uri(entries[index].Url).GetLeftPart(UriPartial.Authority);
                    Logs.Error("Filter list refresh failed", $"List {listId} ({listHost}): {failure.GetType().Name}. {failure.InnerException?.Message ?? failure.Message}");
                    string details = $"{DateTimeOffset.Now:O} List {entries[index].Id} ({target}){Environment.NewLine}{failure}";
                    try
                    {
                        lock (gate)
                            AtomicWrite(listErrorPath, details);
                    }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                    {
                        Console.Error.WriteLine($"Could not write {listErrorPath}: {error.Message}{Environment.NewLine}{details}");
                    }
                }
            }

            Edit edit = Settings;
            DomainFilter compiled = Compile(edit.CustomRules, entries, data.SafeBrowsingLists ?? [], subscriptionDirectory,
                new NamedClients(edit.Clients ?? [], edit.GlobalServicePolicy, edit.SafeSearchProviders));
            lock (gate)
            {
                string detail = $"List {listId} ({listHost})";
                if (action is "refresh" or "scheduled refresh" or "add")
                    detail += entries[index].Error is null ? "; download succeeded" : "; download failed";
                Logs.Change(actor, "Filter list " + action, detail, () =>
                {
                    Save(data with { Lists = entries });
                    FilterLists.Cleanup(subscriptionDirectory, entries, data.SafeBrowsingLists ?? []);
                    Resolver.Update(compiled, ParseUpstreams(edit, Resolver.Upstreams, true), new BlockingResponse(edit.Blocking!),
                        edit.DisableIpv6, edit.NeverForwardPrivateReverseLookups);
                });
            }
            Volatile.Write(ref status, FilterStatus("Applied", compiled));
        }
        catch (Exception error) when (error is IOException or ArgumentException or UnauthorizedAccessException)
        {
            Logs.Error("Filter list update failed", error.Message);
            Volatile.Write(ref listError, error.Message);
        }
        finally
        {
            Volatile.Write(ref listsBusy, 0);
        }
    }

    private void Work()
    {
        foreach (Action job in jobs.GetConsumingEnumerable())
        {
            if (stop.IsCancellationRequested)
                break;
            try { job(); }
            catch (Exception error) when (error is IOException or ArgumentException or UnauthorizedAccessException)
            {
                Logs.Error("Settings update failed", error.Message);
                Volatile.Write(ref status, status with { Message = "Update failed: " + error.Message });
            }
        }
    }

    internal DomainFilter PreviewRules(string rules) =>
        Compile(rules, data.Lists ?? [], data.SafeBrowsingLists ?? [], subscriptionDirectory, Resolver.CurrentFilter.Clients);

    private static DomainFilter Compile(string custom, FilterLists.StoredList[] entries,
        FilterLists.StoredList[] safeBrowsing, string subscriptionDirectory, NamedClients clients)
    {
        var allowlist = new DomainFilter(FilterLists.Rules(entries, true, subscriptionDirectory), clients);
        return new DomainFilter(FilterLists.Lines(custom).Select(static line => new DomainFilter.Input(line, "Custom rules"))
            .Concat(FilterLists.Rules(entries, false, subscriptionDirectory))
            .Concat(safeBrowsing.SelectMany(entry => FilterLists.Rules(entry,
                "Safe Browsing: " + entry.Url, subscriptionDirectory))), clients)
        {
            Allowlist = allowlist.RuleCount == 0 && allowlist.Unsupported == 0 ? null : allowlist
        };
    }

    private static FilterLists.StoredList NewSafeBrowsingList() =>
        new(Guid.NewGuid(), SafeBrowsingUrl, false, true, null, null, null, null, null);

    private static Status FilterStatus(string message, DomainFilter filter) =>
        new(message, filter.RuleCount + (filter.Allowlist?.RuleCount ?? 0),
            filter.Unsupported + (filter.Allowlist?.Unsupported ?? 0));

    private DnsUpstream ParseUpstream(string value, bool requireAddress)
    {
        if (value.StartsWith("tls://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(value, UriKind.Absolute, out Uri? uri) || uri.Scheme != "tls" || uri.UserInfo.Length != 0 ||
                uri.AbsolutePath != "/" || uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
                Uri.CheckHostName(uri.DnsSafeHost) != UriHostNameType.Dns)
                throw new ArgumentException("Use tls://server-name for DNS-over-TLS, optionally followed by :port.");

            string serverName = uri.IdnHost;
            int port = uri.IsDefaultPort ? 853 : uri.Port;
            if (IPAddress.TryParse(serverName, out _) || port is < 1 or > ushort.MaxValue)
                throw new ArgumentException("DNS-over-TLS requires a DNS server name and a valid port.");

            IPAddress[] resolved;
            try
            {
                resolved = Dns.GetHostAddresses(serverName);
            }
            catch (SocketException error)
            {
                if (requireAddress)
                    throw new ArgumentException($"Could not resolve DNS-over-TLS server '{serverName}': {error.Message}");
                resolved = [];
            }
            if (requireAddress && resolved.Length == 0)
                throw new ArgumentException($"Could not resolve DNS-over-TLS server '{serverName}'.");

            IPEndPoint[] addresses = resolved.Select(address => new IPEndPoint(address, port)).ToArray();
            ValidateUpstreamAddresses(addresses);
            return new DnsUpstream(value, serverName, port, addresses);
        }

        IPEndPoint? endpoint;
        if (IPAddress.TryParse(value, out IPAddress? address))
            endpoint = new IPEndPoint(address, 53);
        else if (!IPEndPoint.TryParse(value, out endpoint))
            throw new ArgumentException("Use an IP address with an optional port for plain DNS, or tls://server-name for DNS-over-TLS.");
        if (endpoint.Port == 0 || endpoint.Address.Equals(IPAddress.Any) || endpoint.Address.Equals(IPAddress.IPv6Any))
            throw new ArgumentException("Use a specific upstream IP address and a valid port.");
        ValidateUpstreamAddresses([endpoint]);
        return DnsUpstream.Plain(endpoint);
    }

    private void ValidateUpstreamAddresses(IPEndPoint[] addresses)
    {
        if (addresses.Any(endpoint => endpoint.Port == dnsPort && dnsAddresses.Contains(endpoint.Address)))
            throw new ArgumentException("The upstream must differ from the local DNS listener.");
    }

    private DnsUpstream[] ParseUpstreams(Edit edit, DnsUpstream[] existing, bool requireAddress)
    {
        DnsUpstream Parse(string value) => existing.FirstOrDefault(upstream => upstream.Setting == value)
            ?? ParseUpstream(value, requireAddress);

        var upstreams = new List<DnsUpstream> { Parse(edit.Upstream) };
        foreach (string fallback in edit.FallbackUpstreams ?? [])
        {
            DnsUpstream upstream = Parse(fallback);
            if (upstreams.Any(existingUpstream => SameUpstream(existingUpstream, upstream)))
                throw new ArgumentException("Upstream servers must be unique.");
            upstreams.Add(upstream);
        }
        if (upstreams.Count > 8)
            throw new ArgumentException("Use up to eight upstream servers, including the primary server.");
        return upstreams.ToArray();
    }

    private static bool SameUpstream(DnsUpstream left, DnsUpstream right) =>
        left.UsesTls && right.UsesTls
            ? left.Port == right.Port && string.Equals(left.ServerName, right.ServerName, StringComparison.OrdinalIgnoreCase)
            : !left.UsesTls && !right.UsesTls && left.Addresses[0].Equals(right.Addresses[0]);

    private void Save(Data updated)
    {
        AtomicWrite(path, JsonSerializer.Serialize(updated, DiskJson.Default.Data));
        Volatile.Write(ref data, updated);
    }

    public static void AtomicWrite(string path, string content)
    {
        string temporary = path + ".tmp";
        File.WriteAllText(temporary, content);
        File.Move(temporary, path, true);
    }

    private static byte[] Derive(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32);

    public void Dispose()
    {
        stop.Cancel();
        refreshTimer.DisposeAsync().AsTask().GetAwaiter().GetResult();
        jobs.CompleteAdding();
        worker.Join();
        stop.Dispose();
        jobs.Dispose();
        if (ownsClient)
            client.Dispose();
    }
}
