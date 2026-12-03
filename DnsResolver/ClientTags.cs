internal readonly record struct TagConstraint(uint Included, uint Excluded, bool RequiresIncluded, string? UnknownTags)
{
    public bool Matches(uint tags) =>
        (Excluded & tags) == 0 && (!RequiresIncluded || (Included & tags) != 0);

    public static bool TryParse(string value, out TagConstraint constraint)
    {
        constraint = default;
        uint include = 0;
        uint exclude = 0;
        bool requiresIncluded = false;
        HashSet<string>? unknown = null;
        foreach (string entry in value.Split('|'))
        {
            bool negate = entry.StartsWith('~');
            if (entry.Length == (negate ? 1 : 0))
                return false;
            requiresIncluded |= !negate;
            if (!ClientTags.TryGetBit(negate ? entry[1..] : entry, out uint bit))
            {
                // The reference accepts rule tags that no registered client can have.
                (unknown ??= new HashSet<string>(StringComparer.Ordinal)).Add(entry);
                continue;
            }
            if (negate)
                exclude |= bit;
            else
                include |= bit;
        }
        string? unknownTags = unknown is null ? null : string.Join('|', unknown.Order(StringComparer.Ordinal));
        constraint = new TagConstraint(include, exclude, requiresIncluded, unknownTags);
        return true;
    }
}

internal static class ClientTags
{
    internal static readonly string[] Supported =
    [
        "device_audio", "device_camera", "device_gameconsole", "device_laptop", "device_nas",
        "device_other", "device_pc", "device_phone", "device_printer", "device_securityalarm",
        "device_tablet", "device_tv", "os_android", "os_ios", "os_linux", "os_macos", "os_other",
        "os_windows", "user_admin", "user_child", "user_regular"
    ];

    public static bool TryGetBit(string? tag, out uint bit)
    {
        int index = Array.IndexOf(Supported, tag);
        bit = index < 0 ? 0 : 1U << index;
        return index >= 0;
    }
}
