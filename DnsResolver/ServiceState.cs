using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal sealed class ServiceState : IDisposable
{
    internal sealed record Edit(string Upstream, string CustomRules, ClientRegistration[]? Clients,
        ServicePolicy? GlobalServicePolicy, BlockingResponse.BlockingSettings? Blocking, string[]? SafeSearchProviders);
    internal sealed record Data(Edit Settings, string? Salt, string? Password, LocalRewrites.Entry[]? Rewrites,
        FilterLists.StoredList[]? Lists, int ListRefreshHours);
    internal sealed record Status(string Message, int Rules, int Unsupported);

    private readonly string path;
    private readonly string setupPath;
    private readonly string listErrorPath;
    private readonly IPAddress[] dnsAddresses;
    private readonly int dnsPort;
    private readonly object gate = new();
    private readonly BlockingCollection<Action> jobs = new(1);
    private readonly CancellationTokenSource stop = new();
    private readonly Thread worker;
    private readonly Timer refreshTimer;
    private static readonly TimeSpan RefreshPoll = TimeSpan.FromMinutes(1);
    private readonly HttpClient client = new(new HttpClientHandler { AllowAutoRedirect = false })
        { Timeout = TimeSpan.FromSeconds(15) };
    private Data data;
    private Status status;
    private int listsBusy;
    private string? listError;
    private string? setup;
    private readonly Dictionary<string, DateTimeOffset> sessions = new(StringComparer.Ordinal);

    public ServiceState(string directory, IPAddress[] dnsAddresses, int dnsPort)
    {
        this.dnsAddresses = dnsAddresses;
        this.dnsPort = dnsPort;
        path = Path.Combine(directory, "state.json");
        setupPath = Path.Combine(directory, "setup-code.txt");
        listErrorPath = Path.Combine(directory, "filter-list-error.log");
        data = File.Exists(path)
            ? JsonSerializer.Deserialize(File.ReadAllText(path), DiskJson.Default.Data) ?? throw new IOException("Invalid state.json.")
            : new Data(new Edit("1.1.1.1:53", "", [], null, BlockingResponse.DefaultSettings, null), null, null, null, [], 0);
        ClientRegistration[] registrations = data.Settings.Clients ?? [];
        data = data with { Settings = data.Settings with
            { Clients = registrations, Blocking = data.Settings.Blocking ?? BlockingResponse.DefaultSettings } };
        var filter = Compile(data.Settings.CustomRules, data.Lists ?? [],
            new NamedClients(registrations, data.Settings.GlobalServicePolicy, data.Settings.SafeSearchProviders));
        Resolver = new Resolver(filter, ParseUpstream(data.Settings.Upstream),
            new BlockingResponse(data.Settings.Blocking!), TimeProvider.System);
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
    }

    public Resolver Resolver { get; }
    public bool NeedsSetup => Volatile.Read(ref data).Password is null;
    public Edit Settings => Volatile.Read(ref data).Settings;
    public LocalRewrites.Entry[] Rewrites => Volatile.Read(ref data).Rewrites ?? [];
    public FilterLists.Row[] Lists => FilterLists.Rows(Volatile.Read(ref data).Lists ?? []);
    public bool ListsBusy => Volatile.Read(ref listsBusy) != 0;
    public string? ListError => Volatile.Read(ref listError);
    public int ListRefreshHours => Volatile.Read(ref data).ListRefreshHours;

    public void SetListRefreshHours(int hours)
    {
        lock (gate)
        {
            Save(data with { ListRefreshHours = hours });
            refreshTimer.Change(hours > 0 ? TimeSpan.Zero : Timeout.InfiniteTimeSpan, RefreshPoll);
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
            if (current.ListRefreshHours is < 1 or > 168 || current.Lists is not { Length: > 0 } entries)
                return;
            DateTimeOffset now = DateTimeOffset.UtcNow;
            int index = Array.FindIndex(entries, entry => FilterLists.IsDue(entry, current.ListRefreshHours, now));
            if (index < 0)
                return;
            var snapshot = (FilterLists.StoredList[])entries.Clone();
            queued = jobs.TryAdd(() => ApplyListChange(snapshot, index, "scheduled refresh"));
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

    public bool ChangeRewrite(LocalRewrites.Change change)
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
            Save(data with { Rewrites = updated });
            Resolver.UpdateLocalRewrites(compiled);
            return true;
        }
    }
    public Status UpdateStatus => Volatile.Read(ref status);

    public string? SignIn(string? code, string? password, bool initialize)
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
                Save(updated);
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
            sessions.Add(Convert.ToHexString(SHA256.HashData(token)), now.AddHours(8));
            return Convert.ToHexString(token);
        }
    }

    public bool Authorize(string? token, bool logout)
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
            bool active = expires > DateTimeOffset.UtcNow;
            if (logout || !active)
                sessions.Remove(key);
            return active;
        }
    }

    public bool Schedule(Edit edit)
    {
        var prepared = Prepare(edit);
        return jobs.TryAdd(() => ApplySettings(edit.Clients is null && !ReferenceEquals(prepared.Edit.Clients, Settings.Clients)
            ? Prepare(edit) : prepared));
    }

    public bool ScheduleDashboardChange(Func<Edit, Edit> change)
    {
        Prepare(change(Settings));
        return jobs.TryAdd(() => ApplySettings(Prepare(change(Settings))));
    }

    private (Edit Edit, IPEndPoint Upstream, NamedClients Clients, BlockingResponse Blocking) Prepare(Edit edit)
    {
        ArgumentNullException.ThrowIfNull(edit.CustomRules);
        IPEndPoint upstream = ParseUpstream(edit.Upstream);
        if (edit.CustomRules.Length > 262144)
            throw new ArgumentException("Use up to 256 KiB of custom rules.");
        edit = edit with { Clients = edit.Clients ?? Settings.Clients ?? [],
            Blocking = edit.Blocking ?? Settings.Blocking ?? BlockingResponse.DefaultSettings };
        var clients = new NamedClients(edit.Clients, edit.GlobalServicePolicy, edit.SafeSearchProviders);
        return (edit, upstream, clients, new BlockingResponse(edit.Blocking));
    }

    private void ApplySettings((Edit Edit, IPEndPoint Upstream, NamedClients Clients, BlockingResponse Blocking) prepared)
    {
        var (edit, upstream, clients, blocking) = prepared;
        Volatile.Write(ref status, status with { Message = "Updating" });
        DomainFilter compiled = Compile(edit.CustomRules, data.Lists ?? [], clients);
        lock (gate)
        {
            Save(data with { Settings = edit });
            Resolver.Update(compiled, upstream, blocking);
        }
        Volatile.Write(ref status, FilterStatus("Applied", compiled));
    }

    public bool ScheduleListChange(FilterLists.ListChange change)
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
                if (entries.Length >= 8)
                    throw new ArgumentException("Use up to eight filter lists.");
                if (!Uri.TryCreate(change.Url?.Trim(), UriKind.Absolute, out Uri? uri) || uri.Scheme != "https" ||
                    uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 || uri.AbsoluteUri.Length > 2048)
                    throw new ArgumentException("Enter an HTTPS list URL without credentials or a fragment.");
                if (entries.Any(entry => entry.Url == uri.AbsoluteUri && entry.Allowlist == change.Allowlist))
                    throw new ArgumentException("This filter list already exists.");
                index = entries.Length;
                entries = [.. entries, new FilterLists.StoredList(Guid.NewGuid(), uri.AbsoluteUri, change.Allowlist, true, null, null, "", null)];
            }
            else if (index < 0)
                throw new ArgumentException("This filter list no longer exists.");
            Volatile.Write(ref listError, null);
            queued = jobs.TryAdd(() => ApplyListChange(entries, index, change.Action));
            return queued;
        }
        finally
        {
            if (!queued)
                Volatile.Write(ref listsBusy, 0);
        }
    }

    private void ApplyListChange(FilterLists.StoredList[] entries, int index, string action)
    {
        try
        {
            if (action == "scheduled refresh" && !FilterLists.IsDue(entries[index], ListRefreshHours, DateTimeOffset.UtcNow))
                return;
            if (action == "scheduled refresh")
                Volatile.Write(ref listError, null);
            if (action == "remove")
                entries = [.. entries.AsSpan(0, index), .. entries.AsSpan(index + 1)];
            else if (action is "enable" or "disable")
                entries[index] = entries[index] with { Enabled = action == "enable" };
            else
            {
                entries[index] = FilterLists.Refresh(entries[index], entries, client, stop.Token, out Exception? failure)
                    with { LastAttempt = DateTimeOffset.UtcNow };
                if (failure is not null && !stop.IsCancellationRequested)
                {
                    string target = new Uri(entries[index].Url).GetLeftPart(UriPartial.Authority);
                    string details = $"{DateTimeOffset.UtcNow:O} List {entries[index].Id} ({target}){Environment.NewLine}{failure}";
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
            DomainFilter compiled = Compile(edit.CustomRules, entries, new NamedClients(edit.Clients ?? [],
                edit.GlobalServicePolicy, edit.SafeSearchProviders));
            lock (gate)
            {
                Save(data with { Lists = entries });
                Resolver.Update(compiled, ParseUpstream(edit.Upstream), new BlockingResponse(edit.Blocking!));
            }
            Volatile.Write(ref status, FilterStatus("Applied", compiled));
        }
        catch (Exception error) when (error is IOException or ArgumentException or UnauthorizedAccessException)
        {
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
                Volatile.Write(ref status, status with { Message = "Update failed: " + error.Message });
            }
        }
    }

    private static DomainFilter Compile(string custom, FilterLists.StoredList[] entries, NamedClients clients)
    {
        var allowlist = new DomainFilter(FilterLists.Rules(entries, true), clients);
        return new DomainFilter(FilterLists.Lines(custom).Select(static line => new DomainFilter.Input(line, "Custom rules"))
            .Concat(FilterLists.Rules(entries, false)), clients)
        {
            Allowlist = allowlist.RuleCount == 0 && allowlist.Unsupported == 0 ? null : allowlist
        };
    }

    private static Status FilterStatus(string message, DomainFilter filter) =>
        new(message, filter.RuleCount + (filter.Allowlist?.RuleCount ?? 0),
            filter.Unsupported + (filter.Allowlist?.Unsupported ?? 0));

    private IPEndPoint ParseUpstream(string value)
    {
        if (!IPEndPoint.TryParse(value, out IPEndPoint? endpoint) || endpoint.Port == 0 ||
            endpoint.Address.Equals(IPAddress.Any) || endpoint.Address.Equals(IPAddress.IPv6Any))
            throw new ArgumentException("Use an upstream IP and port, for example 1.1.1.1:53.");
        if (endpoint.Port == dnsPort && dnsAddresses.Contains(endpoint.Address))
            throw new ArgumentException("The upstream must differ from the local DNS listener.");
        return endpoint;
    }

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
        client.Dispose();
    }
}
