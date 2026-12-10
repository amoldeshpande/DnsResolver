internal static class PrivateReverseLookup
{
    public static bool IsPrivate(ReadOnlySpan<char> name)
    {
        const string ipv4Suffix = ".in-addr.arpa";
        const string ipv6Suffix = ".ip6.arpa";
        if (name.EndsWith(ipv4Suffix, StringComparison.OrdinalIgnoreCase))
            return IsPrivateIpv4(name[..^ipv4Suffix.Length]);
        if (name.EndsWith(ipv6Suffix, StringComparison.OrdinalIgnoreCase))
            return IsPrivateIpv6(name[..^ipv6Suffix.Length]);
        return false;
    }

    private static bool IsPrivateIpv4(ReadOnlySpan<char> labels)
    {
        Span<byte> octets = stackalloc byte[4];
        int count = 0;
        while (!labels.IsEmpty)
        {
            int dot = labels.IndexOf('.');
            ReadOnlySpan<char> label = dot < 0 ? labels : labels[..dot];
            if (!byte.TryParse(label, out byte octet) || count == 4)
                return false;
            octets[count] = octet;
            count++;
            if (dot < 0)
                break;
            labels = labels[(dot + 1)..];
            if (labels.IsEmpty)
                return false;
        }

        int first = octets[count - 1];
        if (first == 10)
            return true;
        if (count < 2)
            return false;
        int second = octets[count - 2];
        return first == 192 && second == 168 || first == 172 && second is >= 16 and <= 31;
    }

    private static bool IsPrivateIpv6(ReadOnlySpan<char> labels)
    {
        int count = 0;
        char last = '\0';
        char previous = '\0';
        while (!labels.IsEmpty)
        {
            int dot = labels.IndexOf('.');
            ReadOnlySpan<char> label = dot < 0 ? labels : labels[..dot];
            if (label.Length != 1 || !Uri.IsHexDigit(label[0]) || count == 32)
                return false;
            previous = last;
            last = char.ToLowerInvariant(label[0]);
            count++;
            if (dot < 0)
                break;
            labels = labels[(dot + 1)..];
            if (labels.IsEmpty)
                return false;
        }

        return count >= 2 && last == 'f' && previous is 'c' or 'd';
    }
}
