using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

internal sealed class ClientDnsRecords
{
    private static ReadOnlySpan<byte> QuestionOwner => [0xc0, 12];
    private readonly Dictionary<string, IPAddress[]> records = new(StringComparer.OrdinalIgnoreCase);
    private readonly string localDomain;

    public static ClientDnsRecords Empty { get; } = new([], [], "");

    public ClientDnsRecords(ClientRegistration[] clients, LocalRewrites.Entry[] rewrites, string? localDomain)
    {
        this.localDomain = NormalizeLocalDomain(localDomain);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rewriteNames = rewrites.Select(static entry => entry.Hostname).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (ClientRegistration client in clients)
        {
            if (string.IsNullOrWhiteSpace(client.DnsHostname))
                continue;
            string hostname = client.DnsHostname.Trim().ToLowerInvariant();
            if (!IsHostname(hostname))
                throw new ArgumentException("Use a single DNS hostname label with letters, numbers, or interior hyphens.");
            string fullHostname = this.localDomain.Length == 0 ? hostname : $"{hostname}.{this.localDomain}";
            if (!names.Add(hostname) || rewriteNames.Contains(hostname) || rewriteNames.Contains(fullHostname))
                throw new ArgumentException($"The DNS hostname {hostname} is already used by a client or DNS rewrite.");

            var addresses = new List<IPAddress>();
            foreach (string value in client.Addresses)
            {
                if (value.Contains('/') || !IPAddress.TryParse(value, out IPAddress? address) ||
                    address.AddressFamily == AddressFamily.InterNetworkV6 &&
                        (address.ScopeId != 0 || address.IsIPv4MappedToIPv6))
                    throw new ArgumentException($"DNS hostname {hostname} requires exact IPv4 or IPv6 addresses, not a CIDR range.");
                if (!addresses.Contains(address))
                    addresses.Add(address);
            }
            records.Add(hostname, addresses.ToArray());
        }
    }

    public bool Contains(ReadOnlySpan<char> hostname) => TryGetRecord(hostname, out _);

    public string DescribeResolution(ReadOnlySpan<char> hostname, ushort type)
    {
        TryGetRecord(hostname, out IPAddress[] addresses);
        int configuredLength = ConfiguredHostnameLength(hostname);
        ReadOnlySpan<char> configuredName = hostname[..configuredLength];
        string configured = addresses.Length == 0 ? "none" : string.Join(", ", addresses);
        if (type is not (1 or 28))
            return $"Matched configured hostname '{configuredName}'. Configured addresses: {configured}; " +
                "this record type returns no address records.";

        AddressFamily family = type == 1 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
        string returned = string.Join(", ", addresses.Where(address => address.AddressFamily == family));
        return $"Matched configured hostname '{configuredName}'. Configured addresses: {configured}; " +
            $"addresses returned: {(returned.Length == 0 ? "none" : returned)}.";
    }

    public static string NormalizeLocalDomain(string? value)
    {
        string domain = value?.Trim() ?? "";
        if (domain.EndsWith('.'))
            domain = domain[..^1];
        if (domain.Length == 0)
            return "";

        int labelStart = 0;
        for (int index = 0; index <= domain.Length; index++)
        {
            if (index != domain.Length && domain[index] != '.')
                continue;
            if (!IsHostname(domain.AsSpan(labelStart, index - labelStart)))
                throw new ArgumentException("Enter a local DNS domain using letters, numbers, hyphens, and dots.");
            labelStart = index + 1;
        }
        if (!DomainFilter.IsDomain(domain))
            throw new ArgumentException("Enter a valid local DNS domain, such as home.arpa.");
        return domain.ToLowerInvariant();
    }

    public int Write(ReadOnlySpan<byte> query, Span<byte> response, int end, ReadOnlySpan<char> hostname,
        ushort type, uint ttl, bool tcp)
    {
        query[..end].CopyTo(response);
        DnsPacket.Error(response, end, 0);
        Span<byte> output = tcp ? response : response[..Math.Min(response.Length, 512)];
        int offset = end;
        ushort count = 0;
        if (type is 1 or 28)
        {
            TryGetRecord(hostname, out IPAddress[] addresses);
            AddressFamily family = type == 1 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
            foreach (IPAddress address in addresses)
            {
                if (address.AddressFamily != family)
                    continue;
                if (!DnsPacket.WriteRecord(output, ref offset, QuestionOwner, type, ttl, address.GetAddressBytes()))
                {
                    response[2] |= 2;
                    break;
                }
                count++;
            }
        }
        BinaryPrimitives.WriteUInt16BigEndian(response[6..], count);
        return offset;
    }

    private bool TryGetRecord(ReadOnlySpan<char> hostname, out IPAddress[] addresses)
    {
        var lookup = records.GetAlternateLookup<ReadOnlySpan<char>>();
        if (lookup.TryGetValue(hostname, out addresses!))
            return true;
        int configuredLength = ConfiguredHostnameLength(hostname);
        if (configuredLength != hostname.Length &&
            lookup.TryGetValue(hostname[..configuredLength], out addresses!))
            return true;
        addresses = [];
        return false;
    }

    private int ConfiguredHostnameLength(ReadOnlySpan<char> hostname)
    {
        if (localDomain.Length == 0 || hostname.Length <= localDomain.Length + 1)
            return hostname.Length;
        int suffixStart = hostname.Length - localDomain.Length;
        return hostname[suffixStart - 1] == '.' &&
            hostname[suffixStart..].Equals(localDomain, StringComparison.OrdinalIgnoreCase)
            ? suffixStart - 1
            : hostname.Length;
    }

    private static bool IsHostname(ReadOnlySpan<char> name)
    {
        if (name.Length is < 1 or > 63 || !char.IsAsciiLetterOrDigit(name[0]) ||
            !char.IsAsciiLetterOrDigit(name[^1]))
            return false;
        foreach (char value in name)
            if (!char.IsAsciiLetterOrDigit(value) && value != '-')
                return false;
        return true;
    }

}
