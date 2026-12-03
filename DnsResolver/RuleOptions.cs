internal static class RuleOptions
{
    public static bool TryReadExcludedDomains(ReadOnlySpan<char> value, out HashSet<string> domains, out string key)
    {
        domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        key = "";
        foreach (string entry in value.ToString().Split('|'))
        {
            if (!DomainFilter.IsDomain(entry))
                return false;
            domains.Add(entry.ToLowerInvariant());
        }
        key = string.Join('|', domains.Order(StringComparer.Ordinal));
        return true;
    }

    public static bool TrySplit(string value, char separator, out List<string> parts)
    {
        parts = [];
        int start = 0;
        char quote = '\0';
        for (int index = 0; index < value.Length; index++)
        {
            char character = value[index];
            if (character == '\\')
            {
                if (++index == value.Length)
                    return false;
            }
            else if (quote != '\0')
            {
                if (character == quote)
                    quote = '\0';
            }
            else if (character is '\'' or '"')
                quote = character;
            else if (character == separator)
            {
                parts.Add(value[start..index]);
                start = index + 1;
            }
        }
        if (quote != '\0')
            return false;
        parts.Add(value[start..]);
        return true;
    }
}
