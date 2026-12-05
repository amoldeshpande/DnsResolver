using System.Net;
using System.Net.Sockets;

internal sealed class LocalRewrites
{
    internal sealed record Entry(string Hostname, string Destination);
    internal sealed record Change(Entry? Before, Entry? After);

    private readonly Dictionary<string, List<RewriteRules.Record>> hosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<RewriteRules.Record>> wildcards = new(StringComparer.OrdinalIgnoreCase);

    public LocalRewrites(Entry[] entries)
    {
        foreach (Entry entry in entries)
        {
            bool wildcard = entry.Hostname.StartsWith("*.", StringComparison.Ordinal);
            string hostname = wildcard ? entry.Hostname[2..] : entry.Hostname;
            if (!DomainFilter.IsDomain(hostname) || entry.Hostname.Equals(entry.Destination, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Enter a hostname or a wildcard such as *.home.arpa, and a different destination.");

            string value = entry.Destination;
            ushort type;
            byte[] bytes;
            if (IPAddress.TryParse(value, out IPAddress? address) &&
                (address.AddressFamily == AddressFamily.InterNetwork || address.ScopeId == 0))
            {
                type = address.AddressFamily == AddressFamily.InterNetwork ? (ushort)1 : (ushort)28;
                bytes = address.GetAddressBytes();
            }
            else if (DomainFilter.IsDomain(value))
            {
                type = 5;
                bytes = RewriteRules.EncodeName(value);
            }
            else
            {
                throw new ArgumentException("Enter an IPv4 address, IPv6 address, or hostname as the destination.");
            }

            var entriesByName = wildcard ? wildcards : hosts;
            if (!entriesByName.TryGetValue(hostname, out List<RewriteRules.Record>? records))
                entriesByName.Add(hostname, records = []);
            if (records.Any(record => record.Value.Equals(value, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException("That rewrite already exists.");
            if (records.Count != 0 && (type == 5 || records[0].Type == 5))
                throw new ArgumentException("An alias must be the only destination for its hostname.");
            records.Add(new RewriteRules.Record(type, value, bytes, 0, 0)
            {
                Origin = RuleOrigin.Create(entry.Hostname + " -> " + value, "DNS rewrites")
            });
        }
    }

    public List<RewriteRules.Record>? Match(ReadOnlySpan<char> name, ushort type)
    {
        if (hosts.Count != 0 && hosts.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(name, out var records) &&
            MatchesType(records, type))
            return records;
        if (wildcards.Count == 0)
            return null;

        var lookup = wildcards.GetAlternateLookup<ReadOnlySpan<char>>();
        ReadOnlySpan<char> suffix = name;
        for (int dot = suffix.IndexOf('.'); dot >= 0; dot = suffix.IndexOf('.'))
        {
            suffix = suffix[(dot + 1)..];
            if (!lookup.TryGetValue(suffix, out records) || !MatchesType(records, type))
                continue;

            return records[0].Type == 5 && name.Equals(records[0].Value, StringComparison.OrdinalIgnoreCase)
                ? null : records;
        }
        return null;
    }

    private static bool MatchesType(List<RewriteRules.Record> records, ushort type)
    {
        foreach (RewriteRules.Record record in records)
            if (record.Type == type || record.Type == 5)
                return true;
        return false;
    }
}
