using System.Buffers;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

internal sealed class DomainFilter
{
    internal enum Action { Pass, Allow, Block }
    private enum Priority { None, Hosts, Block, Allow, ImportantBlock, ImportantAllow }
    internal enum Ending { Separator, End, Prefix }
    internal enum Anchor { Domain, Start, Anywhere, Url, Regex }
    internal readonly record struct Input(string Text, string Source);
    private sealed record ScopedRule(Priority Priority, DnsTypeConstraint? Types, ClientConstraint? Clients,
        TagConstraint Tags, HashSet<string>? ExcludedDomains, RuleOrigin Origin);
    private sealed record HostEntries(List<byte[]> Addresses, RuleOrigin Origin);
    private sealed record PatternRule(string Mask, string Literal, Anchor Anchor, Ending Ending, ScopedRule Rule, Regex? Regex);
    private static readonly SearchValues<char> WildcardHostCharacters = SearchValues.Create(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-%");
    private readonly Dictionary<string, RuleOrigin> blocked = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RuleOrigin> allowed = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RuleOrigin> importantBlocked = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RuleOrigin> importantAllowed = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RuleOrigin> exact = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, HostEntries> hosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<ScopedRule>> scoped = new(StringComparer.OrdinalIgnoreCase);
    private readonly PatternRule[] patterns;
    private readonly PatternRule[] patternFallback;
    private readonly Dictionary<string, List<PatternRule>> patternSuffixes = new(StringComparer.OrdinalIgnoreCase);
    private int scopedCount;
    public RewriteRules Rewrites { get; } = new();
    public NamedClients Clients { get; }
    internal DomainFilter? Allowlist { get; init; }

    public int Unsupported { get; }
    public bool HasAddressBlocks { get; private set; }
    private bool hasClientRules;
    public bool HasClientRules => hasClientRules || Allowlist?.HasClientRules == true;
    public int RuleCount => blocked.Count + allowed.Count + exact.Count + hosts.Count +
        importantBlocked.Count + importantAllowed.Count + scopedCount + patterns.Length + Rewrites.Count;

    public DomainFilter(string path) : this(File.ReadLines(path), NamedClients.Empty) { }

    public DomainFilter(IEnumerable<string> lines, NamedClients clients)
        : this(lines.Select(static line => new Input(line, "Filter file")), clients) { }

    public DomainFilter(IEnumerable<Input> lines, NamedClients clients)
    {
        Clients = clients;
        int skipped = 0;
        var suffixRules = new List<(SuffixRule Rule, RuleOrigin Origin)>();
        var disabled = new HashSet<SuffixRule>();
        foreach (Input input in lines)
        {
            string line = input.Text.Trim();
            if (line.Length == 0 || line[0] is '!' or '#')
                continue;

            if (TryReadSuffix(line, out SuffixRule suffix, out bool badfilter))
            {
                if (badfilter)
                    disabled.Add(suffix with { Types = null, Clients = null, ExcludedDomains = null, Regex = null });
                else
                {
                    bool simpleSuffix = suffix.Anchor == Anchor.Domain && suffix.Ending == Ending.Separator &&
                        suffix.Types is null && suffix.Clients is null && suffix.Tags == default &&
                        suffix.ExcludedDomains is null && suffix.Regex is null && !suffix.Domain.Contains('*');
                    RuleOrigin origin = simpleSuffix
                        ? RuleOrigin.CreateSuffix(suffix.Domain, input.Source, suffix.Exception, suffix.Important)
                        : RuleOrigin.Create(line, input.Source);
                    suffixRules.Add((suffix, origin));
                }
            }
            else if (IsDomain(line) || IsIpv6(line))
            {
                exact.TryAdd(line, RuleOrigin.Create(line, input.Source));
                HasAddressBlocks |= CouldMatchAddress(line);
            }
            else if (Rewrites.Add(line, input.Source))
                continue;
            else
            {
                string[] fields = line.Split('#', 2)[0]
                    .Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length >= 2 && IPAddress.TryParse(fields[0], out IPAddress? address))
                {
                    byte[] bytes = address.GetAddressBytes();
                    RuleOrigin origin = RuleOrigin.Create(line, input.Source);
                    foreach (string name in fields.Skip(1))
                        if (IsDomain(name))
                        {
                            if (!hosts.TryGetValue(name, out HostEntries? entries))
                                hosts.Add(name, entries = new HostEntries([], origin));
                            if (!entries.Addresses.Exists(existing => existing.AsSpan().SequenceEqual(bytes)))
                                entries.Addresses.Add(bytes);
                            HasAddressBlocks |= CouldMatchAddress(name);
                        }
                }
                else
                    skipped++;
            }
        }
        Rewrites.RemoveDisabled();
        var patternRules = new List<PatternRule>();
        var fallbackRules = new List<PatternRule>();
        foreach ((SuffixRule rule, RuleOrigin origin) in suffixRules)
        {
            if (disabled.Contains(rule with { Types = null, Clients = null, ExcludedDomains = null, Regex = null }))
                continue;

            bool wildcard = rule.Domain.Contains('*');
            bool patterned = wildcard || rule.Anchor != Anchor.Domain || rule.Ending != Ending.Separator;
            if (patterned || rule.Types is not null || rule.Clients is not null || rule.Tags != default ||
                rule.ExcludedDomains is not null)
            {
                Priority priority = rule.Exception
                    ? rule.Important ? Priority.ImportantAllow : Priority.Allow
                    : rule.Important ? Priority.ImportantBlock : Priority.Block;
                var scopedRule = new ScopedRule(priority, rule.Types, rule.Clients, rule.Tags, rule.ExcludedDomains, origin);
                if (patterned)
                {
                    string literal = rule.Regex is null ? rule.Domain.Split('*').MaxBy(static part => part.Length)! : "";
                    var entry = new PatternRule(rule.Domain, literal, rule.Anchor, rule.Ending, scopedRule, rule.Regex);
                    patternRules.Add(entry);
                    int dot = rule.Domain.IndexOf('.', rule.Domain.LastIndexOf('*') + 1);
                    if (dot < 0 || rule.Ending == Ending.Prefix)
                        fallbackRules.Add(entry);
                    else
                    {
                        string key = rule.Domain[(dot + 1)..];
                        if (!patternSuffixes.TryGetValue(key, out List<PatternRule>? rules))
                            patternSuffixes.Add(key, rules = []);
                        rules.Add(entry);
                    }
                }
                else
                {
                    if (!scoped.TryGetValue(rule.Domain, out List<ScopedRule>? rules))
                        scoped.Add(rule.Domain, rules = []);
                    rules.Add(scopedRule);
                    scopedCount++;
                }
                hasClientRules |= rule.Clients is not null || rule.Tags != default;
            }
            else
            {
                Dictionary<string, RuleOrigin> target = rule.Exception
                    ? rule.Important ? importantAllowed : allowed
                    : rule.Important ? importantBlocked : blocked;
                target.TryAdd(rule.Domain, origin);
            }
            if (!rule.Exception && rule.ExcludedDomains is null)
                HasAddressBlocks |= rule.Regex is not null || (rule.Anchor == Anchor.Anywhere
                    ? rule.Domain.All(static value => char.IsAsciiHexDigit(value) || value is '.' or '*' or ':')
                    : rule.Ending == Ending.Prefix
                    ? char.IsAsciiDigit(rule.Domain[0]) || rule.Domain[0] == '*' || !rule.Domain.Contains('.')
                    : wildcard
                    ? !rule.Domain.Contains('.') || CouldMatchAddress(rule.Domain.Replace('*', '0'))
                    : CouldMatchAddress(rule.Domain));
        }
        patterns = patternRules.ToArray();
        patternFallback = fallbackRules.ToArray();
        Unsupported = skipped;
        Console.WriteLine($"Loaded {RuleCount} active rules; skipped {skipped} unsupported lines.");
    }

    public bool IsAllowlisted(ReadOnlySpan<char> name, ushort type, ClientIdentity client, out RuleOrigin? origin)
    {
        origin = null;
        return Allowlist is { } list && list.Decide(name, type, client, out _, out origin) != Action.Pass;
    }

    public Action Decide(ReadOnlySpan<char> name, ushort type, ClientIdentity client, out bool hostsMatch,
        out RuleOrigin? origin)
    {
        Priority result = MatchUntyped(name, out origin);
        if (scopedCount != 0 && result != Priority.ImportantAllow)
            result = MatchScoped(name, type, client, result, ref origin);
        if (patterns.Length != 0 && result != Priority.ImportantAllow)
            result = MatchPatterns(name, type, client, result, ref origin);
        hostsMatch = result == Priority.Hosts;
        return result switch
        {
            Priority.Allow or Priority.ImportantAllow => Action.Allow,
            Priority.Hosts or Priority.Block or Priority.ImportantBlock => Action.Block,
            _ => Action.Pass
        };
    }

    public IReadOnlyList<byte[]> GetHostsAddresses(ReadOnlySpan<char> name) =>
        hosts.GetAlternateLookup<ReadOnlySpan<char>>()[name].Addresses;

    private Priority MatchPatterns(ReadOnlySpan<char> name, ushort type, ClientIdentity client, Priority result,
        ref RuleOrigin? origin)
    {
        // A separator inside a wire name can end a match before the last label.
        if (name.ContainsAnyExcept(WildcardHostCharacters))
            return MatchPatternRules(patterns, name, type, client, result, ref origin);

        result = MatchPatternRules(patternFallback, name, type, client, result, ref origin);
        if (patternSuffixes.Count == 0 || result == Priority.ImportantAllow)
            return result;

        var lookup = patternSuffixes.GetAlternateLookup<ReadOnlySpan<char>>();
        ReadOnlySpan<char> suffix = name;
        for (int dot = suffix.IndexOf('.'); dot >= 0; dot = suffix.IndexOf('.'))
        {
            suffix = suffix[(dot + 1)..];
            if (lookup.TryGetValue(suffix, out List<PatternRule>? rules))
                result = MatchPatternRules(CollectionsMarshal.AsSpan(rules), name, type, client, result, ref origin);
            if (result == Priority.ImportantAllow)
                break;
        }
        return result;
    }

    private static Priority MatchPatternRules(ReadOnlySpan<PatternRule> rules, ReadOnlySpan<char> name, ushort type,
        ClientIdentity client, Priority result, ref RuleOrigin? origin)
    {
        foreach (PatternRule pattern in rules)
        {
            ScopedRule rule = pattern.Rule;
            if (rule.Priority <= result ||
                (rule.Types is not null && !rule.Types.Matches(type)) ||
                (rule.Clients is not null && !rule.Clients.Matches(client)) ||
                !rule.Tags.Matches(client.Tags) ||
                !name.Contains(pattern.Literal, StringComparison.OrdinalIgnoreCase) ||
                !(pattern.Regex?.IsMatch(name) ?? MatchesPattern(pattern.Mask, name, pattern.Anchor, pattern.Ending)) ||
                IsExcluded(rule.ExcludedDomains, name))
                continue;
            result = rule.Priority;
            origin = rule.Origin;
            if (result == Priority.ImportantAllow)
                break;
        }
        return result;
    }

    private static bool MatchesPattern(ReadOnlySpan<char> mask, ReadOnlySpan<char> name, Anchor anchor, Ending ending)
    {
        if (anchor == Anchor.Anywhere)
        {
            int star = mask.IndexOf('*');
            ReadOnlySpan<char> prefix = star < 0 ? mask : mask[..star];
            if (prefix.IsEmpty)
                return MatchesPatternAtStart(mask, name, ending);
            while (true)
            {
                int start = name.IndexOf(prefix, StringComparison.OrdinalIgnoreCase);
                if (start < 0)
                    return false;
                if (MatchesPatternAtStart(mask, name[start..], ending))
                    return true;
                name = name[(start + 1)..];
            }
        }

        if (MatchesPatternAtStart(mask, name, ending))
            return true;
        if (anchor is Anchor.Start or Anchor.Url)
            return false;

        // The domain anchor may start at a label boundary within the hostname.
        for (int index = 0; index < name.Length; index++)
        {
            char value = name[index];
            if (value == '.')
            {
                if (index != 0 && MatchesPatternAtStart(mask, name[(index + 1)..], ending))
                    return true;
            }
            else if (!char.IsAsciiLetterOrDigit(value) && value is not '-' and not '_')
                break;
        }
        return false;
    }

    private static bool MatchesPatternAtStart(ReadOnlySpan<char> mask, ReadOnlySpan<char> name, Ending ending)
    {
        int part = 0, index = 0, afterStar = -1, starEnd = 0;
        while (true)
        {
            if (part == mask.Length)
            {
                // The terminal caret matches the end or a separator.
                if (index == name.Length || ending == Ending.Prefix ||
                    ((ending == Ending.Separator || index == name.Length - 1) &&
                        !char.IsAsciiLetterOrDigit(name[index]) && name[index] is not ('.' or '%' or '_' or '-' or ' ')))
                    return true;
            }
            else if (mask[part] == '*')
            {
                afterStar = ++part;
                starEnd = index;
                continue;
            }
            else if (index < name.Length && mask[part] == char.ToLowerInvariant(name[index]))
            {
                part++;
                index++;
                continue;
            }

            if (afterStar < 0 || starEnd == name.Length)
                return false;
            part = afterStar;
            index = ++starEnd;
        }
    }

    private Priority MatchUntyped(ReadOnlySpan<char> name, out RuleOrigin? origin)
    {
        if (FindSuffix(importantAllowed, name, out origin))
            return Priority.ImportantAllow;
        if (FindSuffix(importantBlocked, name, out origin))
            return Priority.ImportantBlock;
        if (FindSuffix(allowed, name, out origin))
            return Priority.Allow;
        if (exact.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(name, out origin) ||
            FindSuffix(blocked, name, out origin))
            return Priority.Block;
        if (hosts.Count != 0 && hosts.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(name, out HostEntries? entries))
        {
            origin = entries.Origin;
            return Priority.Hosts;
        }
        return Priority.None;
    }

    private Priority MatchScoped(ReadOnlySpan<char> name, ushort type, ClientIdentity client, Priority result,
        ref RuleOrigin? origin)
    {
        ReadOnlySpan<char> originalName = name;
        var lookup = scoped.GetAlternateLookup<ReadOnlySpan<char>>();
        while (true)
        {
            if (lookup.TryGetValue(name, out List<ScopedRule>? rules))
            {
                foreach (ScopedRule rule in rules)
                {
                    if (rule.Priority <= result ||
                        (rule.Types is not null && !rule.Types.Matches(type)) ||
                        (rule.Clients is not null && !rule.Clients.Matches(client)) ||
                        !rule.Tags.Matches(client.Tags) ||
                        IsExcluded(rule.ExcludedDomains, originalName))
                        continue;
                    result = rule.Priority;
                    origin = rule.Origin;
                    if (result == Priority.ImportantAllow)
                        return result;
                }
            }
            int dot = name.IndexOf('.');
            if (dot < 0)
                return result;
            name = name[(dot + 1)..];
        }
    }

    internal static bool IsExcluded(HashSet<string>? domains, ReadOnlySpan<char> name)
    {
        return domains is not null && (MatchesSuffix(domains, name) ||
            ((name.Contains(':') || name.Count('.') == 3) && IPAddress.TryParse(name, out _)));
    }

    private readonly record struct SuffixRule(string Domain, Anchor Anchor, Ending Ending, bool Exception, bool Important,
        string? TypeKey, string? ClientKey, string? ExclusionKey, DnsTypeConstraint? Types, ClientConstraint? Clients,
        TagConstraint Tags, HashSet<string>? ExcludedDomains, Regex? Regex);

    private static bool TryReadSuffix(string line, out SuffixRule rule, out bool badfilter)
    {
        rule = default;
        badfilter = false;
        DnsTypeConstraint? types = null;
        ClientConstraint? clients = null;
        TagConstraint tags = default;
        HashSet<string>? excluded = null;
        string? exclusionKey = null;
        bool exception = line.StartsWith("@@", StringComparison.Ordinal);
        ReadOnlySpan<char> pattern = line.AsSpan(exception ? 2 : 0);
        int modifier = FindModifier(pattern);
        if (!TryReadHostPattern(modifier < 0 ? pattern : pattern[..modifier], out HostPattern host))
            return false;
        if (host.Anchor == Anchor.Anywhere && !exception && modifier < 0 && host.Ending == Ending.Prefix &&
            !host.Mask.Contains('*') && (IsDomain(host.Mask) || IsIpv6(host.Mask)))
            return false;

        bool important = false;
        if (modifier >= 0)
        {
            if (!RuleOptions.TrySplit(pattern[(modifier + 1)..].ToString(), ',', out List<string> options))
                return false;
            foreach (string part in options)
            {
                ReadOnlySpan<char> option = part;
                if (!important && option.SequenceEqual("important"))
                    important = true;
                else if (!badfilter && option.SequenceEqual("badfilter"))
                    badfilter = true;
                else if (types is null && option.StartsWith("dnstype=", StringComparison.Ordinal))
                {
                    types = DnsTypeConstraint.Parse(option[8..].ToString());
                    if (types is null)
                        return false;
                }
                else if (clients is null && option.StartsWith("client=", StringComparison.Ordinal))
                {
                    clients = ClientConstraint.Parse(option[7..].ToString());
                    if (clients is null)
                        return false;
                }
                else if (tags == default && option.StartsWith("ctag=", StringComparison.Ordinal))
                {
                    if (!TagConstraint.TryParse(option[5..].ToString(), out tags))
                        return false;
                }
                else if (excluded is null && option.StartsWith("denyallow=", StringComparison.Ordinal))
                {
                    if (!RuleOptions.TryReadExcludedDomains(option[10..], out excluded, out exclusionKey))
                        return false;
                }
                else
                    return false;
            }
        }

        rule = new SuffixRule(host.Mask,
            host.Anchor, host.Ending, exception, important,
            types?.Key, clients?.Key, exclusionKey, types, clients, tags, excluded, host.Regex);
        return true;
    }

    internal readonly record struct HostPattern(string Mask, Anchor Anchor, Ending Ending, Regex? Regex)
    {
        internal bool Matches(ReadOnlySpan<char> name) =>
            Regex?.IsMatch(name) ?? MatchesPattern(Mask, name, Anchor, Ending);
    }

    internal static int FindModifier(ReadOnlySpan<char> pattern)
    {
        if (!pattern.StartsWith("/"))
            return pattern.IndexOf('$');
        // A dollar sign inside the expression is a regex anchor, not an option delimiter.
        for (int index = 1; index < pattern.Length - 1; index++)
        {
            if (pattern[index] == '\\')
                index++;
            else if (pattern[index] == '/' && pattern[index + 1] == '$')
                return index + 1;
        }
        return -1;
    }

    internal static bool TryReadHostPattern(ReadOnlySpan<char> pattern, out HostPattern result)
    {
        result = default;

        Anchor anchor = pattern.StartsWith("||") ? Anchor.Domain :
            pattern.StartsWith("|") ? Anchor.Start :
            pattern.StartsWith("://") ? Anchor.Url :
            pattern.StartsWith("/") ? Anchor.Regex : Anchor.Anywhere;
        if (anchor == Anchor.Domain)
            pattern = pattern[2..];
        else if (anchor == Anchor.Start)
            pattern = pattern[1..];
        else if (anchor == Anchor.Url)
            pattern = pattern[3..];

        Ending ending = pattern.EndsWith("^|") ? Ending.End : pattern.EndsWith("^") ? Ending.Separator : Ending.Prefix;
        ReadOnlySpan<char> mask = pattern[..(pattern.Length - (ending == Ending.End ? 2 : ending == Ending.Separator ? 1 : 0))];
        bool wildcard = mask.Contains('*');
        if (anchor == Anchor.Regex)
        {
            if (mask.Length < 3 || !mask.EndsWith("/"))
                return false;
            mask = mask[1..^1];
        }
        else
        {
            ReadOnlySpan<char> validate = ending == Ending.Prefix && mask.EndsWith(".") ? mask[..^1] : mask;
            if (anchor == Anchor.Anywhere && validate.StartsWith("."))
                validate = validate[1..];
            if (wildcard ? !IsDomain(validate.ToString().Replace('*', 'x')) : !IsDomain(validate) && !IsIpv6(validate))
                return false;
        }
        string value = mask.ToString();
        Regex? regex = null;
        if (anchor == Anchor.Regex)
        {
            try
            {
                regex = new Regex(value, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
            }
            catch (Exception error) when (error is ArgumentException or NotSupportedException)
            {
                return false;
            }
        }
        else if (wildcard || anchor != Anchor.Domain || ending != Ending.Separator)
            value = value.ToLowerInvariant();
        result = new HostPattern(value, anchor, ending, regex);
        return true;
    }

    internal static bool FindSuffix(Dictionary<string, RuleOrigin> rules, ReadOnlySpan<char> name, out RuleOrigin? origin)
    {
        origin = null;
        if (rules.Count == 0)
            return false;

        var lookup = rules.GetAlternateLookup<ReadOnlySpan<char>>();
        while (true)
        {
            if (lookup.TryGetValue(name, out origin))
                return true;
            int dot = name.IndexOf('.');
            if (dot < 0)
                return false;
            name = name[(dot + 1)..];
        }
    }

    internal static bool MatchesSuffix(HashSet<string> rules, ReadOnlySpan<char> name)
    {
        if (rules.Count == 0)
            return false;

        var lookup = rules.GetAlternateLookup<ReadOnlySpan<char>>();
        while (true)
        {
            if (lookup.Contains(name))
                return true;

            int dot = name.IndexOf('.');
            if (dot < 0)
                return false;

            name = name[(dot + 1)..];
        }
    }

    internal static bool IsDomain(ReadOnlySpan<char> name)
    {
        if (name.IsEmpty || name.Length > 253)
            return false;
        int labelLength = 0;
        foreach (char value in name)
        {
            if (value == '.')
            {
                if (labelLength is 0 or > 63)
                    return false;
                labelLength = 0;
            }
            else if (char.IsAsciiLetterOrDigit(value) || value is '-' or '_')
                labelLength++;
            else
                return false;
        }

        return labelLength is > 0 and <= 63;
    }

    private static bool IsIpv6(ReadOnlySpan<char> value) =>
        value.Contains(':') && !value.Contains('%') && IPAddress.TryParse(value, out _);

    private static bool CouldMatchAddress(string value)
    {
        if (value.Contains(':'))
            return true;
        ReadOnlySpan<char> lastLabel = value.AsSpan(value.LastIndexOf('.') + 1);
        foreach (char character in lastLabel)
            if (!char.IsAsciiDigit(character))
                return false;
        return true;
    }
}

