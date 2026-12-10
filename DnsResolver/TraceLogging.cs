internal enum TraceLevel
{
    Trace,
    Debug,
    Information,
    Warning,
    Error,
    Critical,
    Off
}

internal sealed record TraceLevels(string Default, string? Resolver, string? Upstream, string? Filtering,
    string? HostMetrics, string? Admin, string? Storage)
{
    public static TraceLevels Defaults { get; } = new("Information", null, null, null, null, null, null);

    public bool IsValid() => IsLevel(Default, false) && IsLevel(Resolver, true) && IsLevel(Upstream, true) &&
        IsLevel(Filtering, true) && IsLevel(HostMetrics, true) && IsLevel(Admin, true) && IsLevel(Storage, true);

    public bool Allows(string area, TraceLevel level)
    {
        string? selected = area switch
        {
            "Resolver" => Resolver,
            "Upstream" => Upstream,
            "Filtering" => Filtering,
            "Host metrics" => HostMetrics,
            "Administration" => Admin,
            "Storage" => Storage,
            _ => null
        };
        string threshold = string.IsNullOrEmpty(selected) ? Default : selected;
        return Enum.TryParse(threshold, false, out TraceLevel minimum) && minimum != TraceLevel.Off &&
            level >= minimum;
    }

    private static bool IsLevel(string? value, bool allowInherit) =>
        (allowInherit && string.IsNullOrEmpty(value)) ||
        (Enum.TryParse(value, false, out TraceLevel level) && Enum.IsDefined(level));
}
