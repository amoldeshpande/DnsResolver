using System.Text.RegularExpressions;

internal sealed class ServiceDomains
{
    private sealed record Pattern(Regex Regex, HashSet<string> Exceptions, RuleOrigin Origin);

    private readonly Dictionary<string, RuleOrigin> suffixes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RuleOrigin> exact = new(StringComparer.OrdinalIgnoreCase);
    private readonly Pattern[] patterns;

    public ServiceDomains(string[] services)
    {
        var special = new List<Pattern>();
        foreach ((string service, string rule) in services.SelectMany(static service =>
            ServiceCatalog.GetRules(service).Select(rule => (Service: service, Rule: rule))).DistinctBy(static item => item.Rule))
        {
            RuleOrigin origin = RuleOrigin.Create(rule, "Blocked service: " + service);
            string[] parts = rule.Split('$', 2);
            string mask = parts[0];
            var exceptions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (parts.Length == 2)
            {
                string options = parts[1];
                if (options.StartsWith("denyallow=", StringComparison.Ordinal))
                    exceptions.UnionWith(options[10..].Split('|'));
                // The reference service matcher leaves the DNS type unset
                // and treats rewrite masks as service block matches.
                else if (options != "dnstype=~CNAME" && options != "dnsrewrite=NXDOMAIN;;")
                    throw new InvalidOperationException($"Unsupported bundled service rule: {rule}.");
            }

            bool domainAnchor = mask.StartsWith("||", StringComparison.Ordinal);
            bool startAnchor = mask.StartsWith('|');
            string body = mask[(domainAnchor ? 2 : startAnchor ? 1 : 0)..];
            if (startAnchor && body.EndsWith('^') && exceptions.Count == 0 &&
                body.AsSpan(0, body.Length - 1).IndexOfAnyExcept("abcdefghijklmnopqrstuvwxyz0123456789.-") < 0)
            {
                (domainAnchor ? suffixes : exact).TryAdd(body[..^1], origin);
                continue;
            }

            string expression = body.StartsWith('/') && body.EndsWith('/')
                ? body[1..^1]
                : (domainAnchor ? @"\A(?:[a-z0-9_.-]+\.)?" : startAnchor ? @"\A" : "") +
                    Regex.Escape(body).Replace(@"\*", ".*", StringComparison.Ordinal)
                        .Replace(@"\^", @"(?:[^ a-z0-9.%_-]|\z)", StringComparison.Ordinal);
            special.Add(new Pattern(new Regex(expression,
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking), exceptions, origin));
        }
        patterns = special.ToArray();
    }

    public bool Matches(ReadOnlySpan<char> name, out RuleOrigin? origin)
    {
        if (exact.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(name, out origin) ||
            DomainFilter.FindSuffix(suffixes, name, out origin))
            return true;

        foreach (Pattern pattern in patterns)
            if (pattern.Regex.IsMatch(name) && !DomainFilter.MatchesSuffix(pattern.Exceptions, name))
            {
                origin = pattern.Origin;
                return true;
            }

        return false;
    }
}
