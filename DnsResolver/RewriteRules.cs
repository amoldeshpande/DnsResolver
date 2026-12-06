using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

internal sealed class RewriteRules
{
    internal sealed record Record(ushort Type, string Value, byte[] Data, int Order, byte ResponseCode)
    {
        public bool Important { get; init; }
        public RuleOrigin? Origin { get; init; }
    }
    private sealed record Rule(Record? Value, bool Exception, bool Exact, bool Important,
        DnsTypeConstraint? Types, ClientConstraint? Clients, TagConstraint Tags, HashSet<string>? Excluded, string? ExclusionKey);
    private readonly record struct DisableKey(string Domain, bool Exception, bool Exact, bool Important, ushort? Type,
        string? Value, byte? ResponseCode, string? Types, string? Clients, TagConstraint Tags, string? Exclusions);
    private readonly Dictionary<string, List<Rule>> domains = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<(string Key, DomainFilter.HostPattern Pattern, Rule Rule)> patterns = [];
    private readonly HashSet<DisableKey> disabled = [];

    public int Count { get; private set; }

    public bool Add(string line, string source)
    {
        bool exception = line.StartsWith("@@", StringComparison.Ordinal);
        ReadOnlySpan<char> body = line.AsSpan(exception ? 2 : 0);
        int marker = DomainFilter.FindModifier(body);
        if (marker <= 0)
            return false;
        ReadOnlySpan<char> modifiers = body[(marker + 1)..];
        if (!modifiers.Contains("dnsrewrite", StringComparison.Ordinal))
            return false;

        ReadOnlySpan<char> pattern = body[..marker];
        bool exact = !pattern.StartsWith("||", StringComparison.Ordinal);
        int prefix = exact ? 1 : 2;
        DomainFilter.HostPattern host = default;
        string key;
        if (pattern.StartsWith("/") || pattern.Contains('*'))
        {
            if (!DomainFilter.TryReadHostPattern(pattern, out host))
                return false;
            key = host.Regex is null ? pattern.ToString().ToLowerInvariant() : pattern.ToString();
        }
        else
        {
            if (!pattern.StartsWith("|") || pattern[^1] != '^' || pattern.Length <= prefix + 1)
                return false;
            ReadOnlySpan<char> domain = pattern[prefix..^1];
            if (!DomainFilter.IsDomain(domain))
                return false;
            key = domain.ToString().ToLowerInvariant();
        }

        string modifierText = modifiers.ToString();
        if (!RuleOptions.TrySplit(modifierText, ',', out List<string> options))
        {
            if (!modifiers.StartsWith("dnsrewrite=NOERROR;TXT;", StringComparison.Ordinal))
                return false;
            options = [modifierText];
        }
        else if (modifiers.StartsWith("dnsrewrite=NOERROR;TXT;", StringComparison.Ordinal) &&
            !options.Skip(1).Any(static option => option.StartsWith("client=", StringComparison.Ordinal) ||
                option.StartsWith("ctag=", StringComparison.Ordinal) || option.StartsWith("dnstype=", StringComparison.Ordinal) ||
                option.StartsWith("denyallow=", StringComparison.Ordinal) || option is "badfilter" or "important"))
            options = [modifierText];
        DnsTypeConstraint? types = null;
        ClientConstraint? clients = null;
        TagConstraint tags = default;
        HashSet<string>? excluded = null;
        string? exclusionKey = null;
        bool badfilter = false;
        bool important = false;
        bool rewrite = false;
        Record? record = null;
        foreach (string option in options)
        {
            if (!rewrite && option.StartsWith("dnsrewrite=", StringComparison.Ordinal))
            {
                record = Parse(option[11..]);
                if (record is null)
                    return false;
                rewrite = true;
            }
            else if (!rewrite && exception && option == "dnsrewrite")
                rewrite = true;
            else if (types is null && option.StartsWith("dnstype=", StringComparison.Ordinal))
            {
                types = DnsTypeConstraint.Parse(option[8..]);
                if (types is null)
                    return false;
            }
            else if (clients is null && option.StartsWith("client=", StringComparison.Ordinal))
            {
                clients = ClientConstraint.Parse(option[7..]);
                if (clients is null)
                    return false;
            }
            else if (tags == default && option.StartsWith("ctag=", StringComparison.Ordinal))
            {
                if (!TagConstraint.TryParse(option[5..], out tags))
                    return false;
            }
            else if (excluded is null && option.StartsWith("denyallow=", StringComparison.Ordinal))
            {
                if (!RuleOptions.TryReadExcludedDomains(option.AsSpan(10), out excluded, out exclusionKey))
                    return false;
            }
            else if (!badfilter && option == "badfilter")
                badfilter = true;
            else if (!important && option == "important")
                important = true;
            else
                return false;
        }
        if (!rewrite)
            return false;

        if (record is not null && !badfilter && !exception)
            record = record with { Important = important, Origin = RuleOrigin.Create(line, source) };
        var rule = new Rule(record, exception, exact, important, types, clients, tags, excluded, exclusionKey);
        if (badfilter)
        {
            disabled.Add(GetDisableKey(key, rule));
            return true;
        }
        if (host.Mask is not null)
            patterns.Add((key, host, rule));
        else
        {
            if (!domains.TryGetValue(key, out List<Rule>? rules))
                domains.Add(key, rules = []);
            rules.Add(rule);
        }
        Count++;
        return true;
    }

    public void RemoveDisabled()
    {
        if (disabled.Count == 0)
            return;
        foreach (var entry in domains)
        {
            Count -= entry.Value.RemoveAll(rule => disabled.Contains(GetDisableKey(entry.Key, rule)));
            if (entry.Value.Count == 0)
                domains.Remove(entry.Key);
        }
        Count -= patterns.RemoveAll(entry => disabled.Contains(GetDisableKey(entry.Key, entry.Rule)));
        disabled.Clear();
    }

    private static DisableKey GetDisableKey(string domain, Rule rule) =>
        new(domain, rule.Exception, rule.Exact, rule.Important, rule.Value?.Type, rule.Value?.Value, rule.Value?.ResponseCode,
            rule.Types?.Key, rule.Clients?.Key, rule.Tags, rule.ExclusionKey);

    public List<Record>? Match(ReadOnlySpan<char> name, ushort type, ClientIdentity client)
    {
        if (Count == 0)
            return null;

        List<Record>? matches = null;
        List<Rule>? exceptions = null;
        var lookup = domains.GetAlternateLookup<ReadOnlySpan<char>>();
        ReadOnlySpan<char> originalName = name;
        bool original = true;
        while (true)
        {
            if (lookup.TryGetValue(name, out List<Rule>? rules))
            {
                foreach (Rule rule in rules)
                {
                    if ((!rule.Exact || original) &&
                        AddMatch(rule, originalName, type, client, ref matches, ref exceptions))
                        return null;
                }
            }
            int dot = name.IndexOf('.');
            if (dot < 0)
                break;
            name = name[(dot + 1)..];
            original = false;
        }

        foreach (var entry in patterns)
        {
            if (entry.Pattern.Matches(originalName) &&
                AddMatch(entry.Rule, originalName, type, client, ref matches, ref exceptions))
                return null;
        }

        if (matches is null)
            return null;
        if (exceptions is not null)
            RemoveExceptions(matches, exceptions);
        if (matches.Count == 0)
            return null;
        matches.Sort(static (left, right) => left.Order.CompareTo(right.Order));
        return matches;
    }

    private static bool AddMatch(Rule rule, ReadOnlySpan<char> name, ushort type, ClientIdentity client,
        ref List<Record>? matches, ref List<Rule>? exceptions)
    {
        if ((rule.Types is not null && !rule.Types.Matches(type)) ||
            (rule.Clients is not null && !rule.Clients.Matches(client)) ||
            !rule.Tags.Matches(client.Tags) ||
            DomainFilter.IsExcluded(rule.Excluded, name))
            return false;

        if (!rule.Exception)
            (matches ??= []).Add(rule.Value!);
        else if (rule.Value is null && rule.Important)
            return true;
        else
            (exceptions ??= []).Add(rule);
        return false;
    }


    private static void RemoveExceptions(List<Record> matches, List<Rule> exceptions)
    {
        for (int index = matches.Count - 1; index >= 0; index--)
        {
            Record match = matches[index];
            foreach (Rule exception in exceptions)
            {
                if (match.Important && !exception.Important)
                    continue;
                if (exception.Value is { } value &&
                    (match.Type != value.Type || match.Value != value.Value))
                    continue;
                matches.RemoveAt(index);
                break;
            }
        }
    }

    private Record? Parse(string value)
    {
        string keyword = value.EndsWith(";;", StringComparison.Ordinal) ? value[..^2] : value;
        byte? responseCode = keyword switch
        {
            "NOERROR" => 0,
            "NXDOMAIN" => 3,
            "SERVFAIL" => 2,
            "REFUSED" => 5,
            _ => null
        };
        if (responseCode is byte code)
            return new Record(0, keyword, [], Count, code);

        ushort type = 0;
        if (value.Contains(';'))
        {
            string[] parts = value.Split(';', 3);
            if (parts.Length != 3 || parts[0] != "NOERROR")
                return null;
            type = parts[1] switch
            {
                "A" => 1, "AAAA" => 28, "CNAME" => 5, "PTR" => 12,
                "MX" => 15, "TXT" => 16, "SRV" => 33, "SVCB" => 64, "HTTPS" => 65, _ => (ushort)0
            };
            if (type == 0)
                return null;
            value = parts[2];
        }

        if (type == 16)
        {
            int length = Encoding.UTF8.GetByteCount(value);
            if (length > byte.MaxValue)
                return null;
            byte[] text = new byte[length + 1];
            text[0] = (byte)length;
            Encoding.UTF8.GetBytes(value, text.AsSpan(1));
            return new Record(type, value, text, Count, 0);
        }
        if (type is 12 or 15 or 33)
            return ParseNamedRecord(type, value);
        if (type is 64 or 65)
        {
            byte[]? binding = ServiceBindingRewrite.Parse(value);
            return binding is null ? null : new Record(type, Convert.ToHexString(binding), binding, Count, 0);
        }

        if (type != 5 && IPAddress.TryParse(value, out IPAddress? ip))
        {
            ushort actual = ip.AddressFamily == AddressFamily.InterNetwork ? (ushort)1 : (ushort)28;
            if ((type != 0 && type != actual) || (actual == 28 && ip.ScopeId != 0))
                return null;
            return new Record(actual, ip.ToString(), ip.GetAddressBytes(), Count, 0);
        }
        if ((type != 0 && type != 5) || !DomainFilter.IsDomain(value) ||
            (type == 0 && value is "NOERROR" or "FORMERR" or "SERVFAIL" or "NXDOMAIN" or
                "NOTIMP" or "REFUSED" or "YXDOMAIN" or "YXRRSET" or "NXRRSET" or "NOTAUTH" or
                "NOTZONE" or "BADVERS" or "BADSIG" or "BADKEY" or "BADTIME" or "BADMODE" or
                "BADNAME" or "BADALG" or "BADTRUNC" or "BADCOOKIE"))
            return null;
        value = value.ToLowerInvariant();
        return new Record(5, value, EncodeName(value), Count, 0);
    }

    private Record? ParseNamedRecord(ushort type, string value)
    {
        int numberCount = type == 15 ? 1 : type == 33 ? 3 : 0;
        string[] fields = value.Split(' ');
        if (fields.Length != numberCount + 1)
            return null;
        string target = fields[^1];
        bool root = type == 33 && target == ".";
        if (target.EndsWith('.'))
            target = target[..^1];
        if (!root && !DomainFilter.IsDomain(target))
            return null;

        target = target.ToLowerInvariant();
        byte[] name = root ? [0] : EncodeName(target);
        byte[] wire = new byte[numberCount * 2 + name.Length];
        for (int index = 0; index < numberCount; index++)
        {
            if (!ushort.TryParse(fields[index], NumberStyles.None, CultureInfo.InvariantCulture, out ushort number))
                return null;
            BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(index * 2), number);
        }
        name.CopyTo(wire, numberCount * 2);
        return new Record(type, Convert.ToHexString(wire), wire, Count, 0);
    }

    internal static byte[] EncodeName(string value)
    {
        byte[] wire = new byte[value.Length + 2];
        int offset = 0;
        foreach (string label in value.Split('.'))
        {
            wire[offset++] = (byte)label.Length;
            foreach (char character in label)
                wire[offset++] = (byte)character;
        }
        return wire;
    }
}
