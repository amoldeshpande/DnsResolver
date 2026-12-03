using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal sealed class ServiceState : IDisposable
{
    internal sealed record Edit(string Upstream, string[] Subscriptions, string CustomRules, ClientRegistration[]? Clients,
        ServicePolicy? GlobalServicePolicy);
    internal sealed record Data(Edit Settings, string RemoteRules, string? Salt, string? Password);
    internal sealed record Status(string Message, int Rules, int Unsupported);

    private readonly string path;
    private readonly string setupPath;
    private readonly IPAddress[] dnsAddresses;
    private readonly int dnsPort;
    private readonly object gate = new();
    private sealed record ConfigurationJob(Edit Edit, NamedClients? Clients);
    private readonly BlockingCollection<ConfigurationJob> jobs = new(1);
    private readonly CancellationTokenSource stop = new();
    private readonly Thread worker;
    private readonly HttpClient client = new(new HttpClientHandler { AllowAutoRedirect = false })
        { Timeout = TimeSpan.FromSeconds(15) };
    private Data data;
    private Status status;
    private string? setup;
    private readonly Dictionary<string, DateTimeOffset> sessions = new(StringComparer.Ordinal);

    public ServiceState(string directory, IPAddress[] dnsAddresses, int dnsPort)
    {
        this.dnsAddresses = dnsAddresses;
        this.dnsPort = dnsPort;
        path = Path.Combine(directory, "state.json");
        setupPath = Path.Combine(directory, "setup-code.txt");
        data = File.Exists(path)
            ? JsonSerializer.Deserialize(File.ReadAllText(path), DiskJson.Default.Data) ?? throw new IOException("Invalid state.json.")
            : new Data(new Edit("1.1.1.1:53", [], "", [], null), "", null, null);
        ClientRegistration[] registrations = data.Settings.Clients ?? [];
        data = data with { Settings = data.Settings with { Clients = registrations } };
        var filter = Compile(data.Settings.CustomRules, data.RemoteRules, new NamedClients(registrations, data.Settings.GlobalServicePolicy));
        Resolver = new Resolver(filter, ParseUpstream(data.Settings.Upstream));
        status = new Status("Ready", filter.RuleCount, filter.Unsupported);
        if (data.Password is null)
        {
            setup = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            AtomicWrite(setupPath, setup);
        }
        else if (File.Exists(setupPath))
            File.Delete(setupPath);

        worker = new Thread(Work) { IsBackground = true };
        worker.Start();
    }

    public Resolver Resolver { get; }
    public bool NeedsSetup => Volatile.Read(ref data).Password is null;
    public Edit Settings => Volatile.Read(ref data).Settings;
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
        ArgumentNullException.ThrowIfNull(edit.CustomRules);
        ArgumentNullException.ThrowIfNull(edit.Subscriptions);
        ParseUpstream(edit.Upstream);
        if (edit.CustomRules.Length > 262144 || edit.Subscriptions.Length > 8)
            throw new ArgumentException("Use up to eight subscriptions and 256 KiB of custom rules.");
        foreach (string url in edit.Subscriptions)
            if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || uri.Scheme != "https" ||
                uri.UserInfo.Length != 0)
                throw new ArgumentException("Subscriptions must be HTTPS URLs without credentials.");
        var clients = new NamedClients(edit.Clients ?? [], edit.GlobalServicePolicy);
        return jobs.TryAdd(new ConfigurationJob(edit, edit.Clients is null ? null : clients));
    }

    private void Work()
    {
        foreach (ConfigurationJob job in jobs.GetConsumingEnumerable())
        {
            if (stop.IsCancellationRequested)
                break;
            Volatile.Write(ref status, status with { Message = "Updating" });
            try
            {
                Edit edit = job.Edit;
                ClientRegistration[] registrations = edit.Clients ?? Settings.Clients ?? [];
                edit = edit with { Clients = registrations };
                string remote = Download(edit.Subscriptions);
                DomainFilter compiled = Compile(edit.CustomRules, remote,
                    job.Clients ?? new NamedClients(registrations, edit.GlobalServicePolicy));
                if (edit.Subscriptions.Length > 0 && compiled.RuleCount == 0)
                    throw new IOException("The subscriptions and custom rules contained no supported rules.");
                IPEndPoint upstream = ParseUpstream(edit.Upstream);
                lock (gate)
                {
                    Save(data with { Settings = edit, RemoteRules = remote });
                    Resolver.Update(compiled, upstream);
                }
                Volatile.Write(ref status, new Status("Applied", compiled.RuleCount, compiled.Unsupported));
            }
            catch (Exception error) when (error is IOException or ArgumentException or HttpRequestException
                or OperationCanceledException or UnauthorizedAccessException)
            {
                Volatile.Write(ref status, status with { Message = "Update failed: " + error.Message });
            }
        }
    }

    private string Download(string[] urls)
    {
        const int limit = 32 * 1024 * 1024;
        using var contents = new MemoryStream();
        byte[] buffer = new byte[16384];
        foreach (string url in urls)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            using HttpResponseMessage response = client.Send(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            response.EnsureSuccessStatusCode();
            using Stream stream = response.Content.ReadAsStream(timeout.Token);
            int length;
            while ((length = stream.ReadAsync(buffer.AsMemory(), timeout.Token).AsTask().GetAwaiter().GetResult()) > 0)
            {
                if (contents.Length + length >= limit)
                    throw new IOException("Combined subscriptions exceed 32 MiB.");
                contents.Write(buffer, 0, length);
            }
            contents.WriteByte((byte)'\n');
        }
        return Encoding.UTF8.GetString(contents.GetBuffer(), 0, (int)contents.Length);
    }

    private static DomainFilter Compile(string custom, string remote, NamedClients clients) =>
        new DomainFilter(Lines(custom).Concat(Lines(remote)), clients);

    private static IEnumerable<string> Lines(string text)
    {
        using var reader = new StringReader(text);
        while (reader.ReadLine() is string line)
            yield return line.TrimStart('\uFEFF');
    }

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
        jobs.CompleteAdding();
        worker.Join();
        stop.Dispose();
        jobs.Dispose();
        client.Dispose();
    }
}
