using System.Net;
using System.Net.Sockets;

internal sealed class ClientConstraint
{
    private readonly IPNetwork[] included;
    private readonly IPNetwork[] excluded;
    private readonly HashSet<string> includedNames;
    private readonly HashSet<string> excludedNames;

    public string Key { get; }

    private ClientConstraint(IPNetwork[] included, IPNetwork[] excluded,
        HashSet<string> includedNames, HashSet<string> excludedNames)
    {
        this.included = included;
        this.excluded = excluded;
        this.includedNames = includedNames;
        this.excludedNames = excludedNames;
        Key = string.Join(',', included.Select(static network => network.ToString()).Order(StringComparer.Ordinal)) +
            "|" + string.Join(',', excluded.Select(static network => network.ToString()).Order(StringComparer.Ordinal)) +
            "|" + NamesKey(includedNames) + "|" + NamesKey(excludedNames);
    }

    private static string NamesKey(HashSet<string> names) =>
        string.Concat(names.Order(StringComparer.Ordinal).Select(static name => $"{name.Length}:{name}"));

    public bool Matches(ClientIdentity client)
    {
        IPAddress address = client.Address.IsIPv4MappedToIPv6 ? client.Address.MapToIPv4() : client.Address;
        if (client.Name is not null && excludedNames.Contains(client.Name))
            return false;
        foreach (IPNetwork network in excluded)
            if (network.Contains(address))
                return false;
        if (included.Length == 0 && includedNames.Count == 0)
            return true;
        if (client.Name is not null && includedNames.Contains(client.Name))
            return true;
        foreach (IPNetwork network in included)
            if (network.Contains(address))
                return true;
        return false;
    }

    public static ClientConstraint? Parse(string value)
    {
        var include = new HashSet<IPNetwork>();
        var exclude = new HashSet<IPNetwork>();
        var includeNames = new HashSet<string>(StringComparer.Ordinal);
        var excludeNames = new HashSet<string>(StringComparer.Ordinal);
        if (!RuleOptions.TrySplit(value, '|', out List<string> parts))
            return null;
        foreach (string part in parts)
        {
            string item = part.Trim();
            bool negate = item.StartsWith('~');
            ReadOnlySpan<char> text = item.AsSpan(negate ? 1 : 0);
            if (text.IsEmpty)
                return null;

            if (text[0] is '\'' or '"')
            {
                if (text.Length < 2 || text[^1] != text[0])
                    return null;
                text = text[1..^1];
            }
            var name = new System.Text.StringBuilder(text.Length);
            for (int index = 0; index < text.Length; index++)
            {
                if (text[index] == '\\' && ++index == text.Length)
                    return null;
                name.Append(text[index]);
            }
            string entry = name.ToString();
            if (entry.Length == 0)
                return null;
            if (TryReadNetwork(entry, out IPNetwork network))
                (negate ? exclude : include).Add(network);
            else
                (negate ? excludeNames : includeNames).Add(entry);
        }
        return new ClientConstraint(include.ToArray(), exclude.ToArray(), includeNames, excludeNames);
    }

    public static bool TryReadNetwork(ReadOnlySpan<char> entry, out IPNetwork network)
    {
        network = default;
        int slash = entry.IndexOf('/');
        ReadOnlySpan<char> addressText = slash < 0 ? entry : entry[..slash];
        if (addressText.Contains('%') || !IPAddress.TryParse(addressText, out IPAddress? address))
            return false;
        bool ipv4 = address.AddressFamily == AddressFamily.InterNetwork;
        if (ipv4 && !addressText.SequenceEqual(address.ToString()))
            return false;
        if (slash >= 0)
            return IPNetwork.TryParse(entry, out network);
        network = new IPNetwork(address, ipv4 ? 32 : 128);
        return true;
    }
}
