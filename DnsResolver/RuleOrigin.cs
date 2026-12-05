internal sealed record RuleOrigin(string Text, string Source)
{
    public static RuleOrigin Create(string text, string source) =>
        new(text.Length <= 1024 ? text : text[..1021] + "...", source);
}

internal sealed record QueryReason(string Source, string? Rule, string? Answer, string? AnswerType)
{
    public static QueryReason FromRule(RuleOrigin origin) => new(origin.Source, origin.Text, null, null);
}
