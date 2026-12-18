using System.Net;

internal sealed record ClientRegistration(string Name, string[] Addresses, string[]? Tags,
    bool UseGlobalServices, ServicePolicy? ServicePolicy, bool BypassFilterRules, string[]? SafeSearchProviders,
    string? DnsHostname);

internal readonly record struct ClientIdentity(IPAddress Address, string? Name, uint Tags,
    ClientServices? Services, bool BypassFilterRules, int SafeSearchProviders);

internal sealed class NamedClients
{
    private readonly record struct RegisteredClient(string Name, uint Tags, ClientServices? Services,
        bool BypassFilterRules, int SafeSearchProviders);
    private readonly Dictionary<IPAddress, RegisteredClient> exact = [];
    private readonly KeyValuePair<IPNetwork, RegisteredClient>[] ranges;
    private readonly ClientServices? globalServices;
    private readonly int globalSafeSearch;

    public static NamedClients Empty { get; } = new([], null, null);

    public NamedClients(ClientRegistration[] registrations, ServicePolicy? globalPolicy, string[]? safeSearchProviders)
    {
        globalServices = globalPolicy is null ? null : new ClientServices(globalPolicy);
        globalSafeSearch = SafeSearch.ReadProviders(safeSearchProviders);
        var names = new HashSet<string>(StringComparer.Ordinal);
        var prefixes = new Dictionary<IPNetwork, RegisteredClient>();
        foreach (ClientRegistration registration in registrations)
        {
            if (registration is null || string.IsNullOrWhiteSpace(registration.Name) ||
                registration.Name != registration.Name.Trim() || registration.Addresses is null ||
                registration.Addresses.Length == 0)
                throw new ArgumentException("Each named client needs a name and at least one IP address or CIDR range.");
            if (!names.Add(registration.Name))
                throw new ArgumentException($"The client name {registration.Name} appears more than once.");
            uint tags = 0;
            foreach (string tag in registration.Tags ?? [])
            {
                if (!ClientTags.TryGetBit(tag, out uint bit))
                    throw new ArgumentException($"Unsupported tag for {registration.Name}: {tag}.");
                tags |= bit;
            }
            if (registration.UseGlobalServices && registration.ServicePolicy is not null)
                throw new ArgumentException($"Choose either network-wide or custom blocked services for {registration.Name}.");
            ClientServices? services = registration.UseGlobalServices ? globalServices :
                registration.ServicePolicy is { } policy ? new ClientServices(policy) : null;
            int safeSearch = registration.SafeSearchProviders is null
                ? globalSafeSearch : SafeSearch.ReadProviders(registration.SafeSearchProviders);
            var entry = new RegisteredClient(registration.Name, tags, services, registration.BypassFilterRules, safeSearch);
            foreach (string address in registration.Addresses)
            {
                if (address is null || !ClientConstraint.TryReadNetwork(address, out IPNetwork network))
                    throw new ArgumentException($"Use valid IP addresses or CIDR ranges for {registration.Name}.");
                bool added = address.Contains('/')
                    ? prefixes.TryAdd(network, entry)
                    : exact.TryAdd(network.BaseAddress, entry);
                if (!added)
                    throw new ArgumentException($"The client address or range {address} appears more than once.");
            }
        }
        ranges = prefixes.OrderByDescending(static entry => entry.Key.PrefixLength).ToArray();
    }

    public ClientIdentity Global => new(IPAddress.None, null, 0, globalServices, false, globalSafeSearch);

    public ClientIdentity Identify(IPAddress address)
    {
        if (exact.Count == 0 && ranges.Length == 0)
            return new ClientIdentity(address, null, 0, globalServices, false, globalSafeSearch);

        IPAddress lookup = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        if (exact.TryGetValue(lookup, out RegisteredClient client))
            return new ClientIdentity(address, client.Name, client.Tags, client.Services,
                client.BypassFilterRules, client.SafeSearchProviders);
        foreach (var entry in ranges)
            if (entry.Key.Contains(lookup))
                return new ClientIdentity(address, entry.Value.Name, entry.Value.Tags,
                    entry.Value.Services, entry.Value.BypassFilterRules, entry.Value.SafeSearchProviders);
        return new ClientIdentity(address, null, 0, globalServices, false, globalSafeSearch);
    }
}
