internal sealed record RuleOrigin(string Text, string Source, string? Domain, bool Exception, bool Important)
{
    public static RuleOrigin Create(string text, string source) =>
        new(text.Length <= 1024 ? text : text[..1021] + "...", source, null, false, false);

    public static RuleOrigin CreateSuffix(string domain, string source, bool exception, bool important) =>
        new(domain, source, domain, exception, important);

    public string DisplayRule => Domain is null ? Text :
        (Exception ? "@@" : "") + "||" + Domain + "^" + (Important ? "$important" : "");
}

internal sealed record QueryReason(string Source, string? Rule, string? Answer, string? AnswerType)
{
    public static QueryReason FromRule(RuleOrigin origin) => new(origin.Source, origin.DisplayRule, null, null);
}
