internal sealed record ServicePolicy(string[] Services, string TimeZone, ServicePause[] Pauses);
internal sealed record ServicePause(int Day, int Start, int End);

internal sealed class ClientServices
{
    private readonly ServicePause?[] pauses = new ServicePause?[7];
    private readonly TimeZoneInfo? zone;
    private readonly ServiceDomains domains;

    public ClientServices(ServicePolicy policy)
    {
        if (policy.Services is not { Length: > 0 } || policy.Pauses is null ||
            string.IsNullOrWhiteSpace(policy.TimeZone))
            throw new ArgumentException("Select at least one service and enter a time zone.");

        domains = new ServiceDomains(policy.Services);

        if (!TimeZoneInfo.TryFindSystemTimeZoneById(policy.TimeZone, out TimeZoneInfo? timeZone))
            throw new ArgumentException($"Unknown time zone: {policy.TimeZone}.");
        foreach (ServicePause pause in policy.Pauses)
        {
            if (pause is null || (uint)pause.Day >= pauses.Length || pause.Start < 0 ||
                pause.End > 1440 || pause.Start >= pause.End || pauses[pause.Day] is not null)
                throw new ArgumentException("Enter at most one pause per day, with a start before its end.");
            pauses[pause.Day] = pause;
        }
        zone = policy.Pauses.Length == 0 ? null : timeZone;
    }

    public bool Blocks(ReadOnlySpan<char> name, TimeProvider clock, out RuleOrigin? origin)
    {
        return domains.Matches(name, out origin) && (zone is null || !IsPaused(clock.GetUtcNow()));
    }

    private bool IsPaused(DateTimeOffset instant)
    {
        DateTimeOffset local = TimeZoneInfo.ConvertTime(instant, zone!);
        ServicePause? pause = pauses[(int)local.DayOfWeek];
        int minute = local.Hour * 60 + local.Minute;
        return pause is not null && pause.Start <= minute && minute < pause.End;
    }
}
