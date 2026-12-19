using System.Net;
using System.Text;

internal static class DomainActions
{
    public static async Task<IResult> Handle(ServiceState state, IFormCollection form, ResolverLogs.AuditActor actor)
    {
        string domain = form["domain"].ToString().TrimEnd('.').ToLowerInvariant();
        if (!DomainFilter.IsDomain(domain) || !ushort.TryParse(form["type"], out ushort type) || type == 0)
            return Results.Text("Invalid domain or record type.", statusCode: 400);

        IPAddress? address = null;
        if (form["client"].ToString().Length > 0 && !IPAddress.TryParse(form["client"], out address))
            return Results.Text("Invalid client address.", statusCode: 400);
        if (address?.IsIPv4MappedToIPv6 == true)
            address = address.MapToIPv4();

        string choice = form["choice"].ToString();
        bool answerBlock = form["answerBlock"] == "true";
        if (choice.Length == 0)
        {
            var menu = new StringBuilder();
            menu.Append($"<strong>{Dashboard.Escape(domain)} and its subdomains</strong>");
            foreach (bool individual in address is null ? new[] { false } : new[] { false, true })
            {
                var client = individual ? state.Resolver.CurrentFilter.Clients.Identify(address!) :
                    state.Resolver.CurrentFilter.Clients.Global;
                string label = !individual ? "all clients" : client.Name ?? address!.ToString();
                string? action = ActionFor(state, domain, type, client, answerBlock);
                if (action is null)
                    menu.Append($"<p>Filtering rules cannot change this answer for {Dashboard.Escape(label)}.</p>");
                else
                {
                    string scope = individual ? "client" : "global";
                    foreach (string option in action.Split('|'))
                        menu.Append($"""<button type="button" data-choice="{scope}-{option}">{option} for {Dashboard.Escape(label)}</button>""");
                }
            }
            return Results.Text(menu.ToString(), "text/html");
        }

        try
        {
            bool saved = await state.ApplyDashboardChange(edit =>
            {
                bool individual = choice.StartsWith("client-", StringComparison.Ordinal);
                if (individual && address is null)
                    throw new ArgumentException("Select a client first.");
                var client = individual ? state.Resolver.CurrentFilter.Clients.Identify(address!) :
                    state.Resolver.CurrentFilter.Clients.Global;
                string? action = ActionFor(state, domain, type, client, answerBlock);
                if (action is null || !action.Split('|').Any(option => choice == (individual ? "client-" : "global-") + option))
                    throw new ArgumentException("The rules changed. Open the menu again.");

                string selector = client.Name is null ? client.Address.ToString() :
                    "'" + client.Name.Replace("\\", "\\\\").Replace("'", "\\'") + "'";
                string suffix = individual ? ",client=" + selector : "";
                string rule = $"||{domain}^$important{suffix}";
                bool allow = choice.EndsWith("-Allow", StringComparison.Ordinal);
                string opposite = allow ? rule : "@@" + rule;
                string desired = allow ? "@@" + rule : rule;
                var lines = edit.CustomRules.ReplaceLineEndings().Split(Environment.NewLine).ToList();
                // Only remove whole rules for this exact domain and scope. Preserve broader and conditional rules.
                int removed = lines.RemoveAll(line => line.Trim().Equals(opposite, StringComparison.OrdinalIgnoreCase) ||
                    (!individual && line.Trim().Equals(opposite.Replace("$important", ""), StringComparison.OrdinalIgnoreCase)) ||
                    (allow && !individual && line.Trim().Equals(domain, StringComparison.OrdinalIgnoreCase)));
                string rules = string.Join(Environment.NewLine, lines).TrimEnd();
                if (removed > 0 && IsBlocked(state.PreviewRules(rules), domain, type, client) != allow)
                    return edit with { CustomRules = rules };
                if (!lines.Any(line => line.Trim().Equals(desired, StringComparison.OrdinalIgnoreCase)))
                    rules = rules.Length == 0 ? desired : rules + Environment.NewLine + desired;
                if (!allow && state.Resolver.CurrentFilter.Decide(domain, type, client, out _, out _) == DomainFilter.Action.Allow &&
                    !IsBlocked(state.PreviewRules(rules), domain, type, client))
                    throw new ArgumentException("An allow rule takes precedence. Review the rules under Filtering.");
                return edit with { CustomRules = rules };
            }, actor);
            return saved ? Results.Text($"Saved for {domain} and its subdomains.") :
                Results.Text("Another change is pending. Try again shortly.", statusCode: 409);
        }
        catch (ArgumentException error)
        {
            return Results.Text(error.Message, statusCode: 400);
        }
    }

    private static string? ActionFor(ServiceState state, string domain, ushort type, ClientIdentity client, bool answerBlock)
    {
        DomainFilter filter = state.Resolver.CurrentFilter;
        if (client.BypassFilterRules || state.Resolver.HasLocalAnswer(domain, type, client) ||
            filter.IsAllowlisted(domain, type, client, out _))
            return null;
        if (IsBlocked(filter, domain, type, client))
            return "Allow";
        return answerBlock && filter.Decide(domain, type, client, out _, out _) == DomainFilter.Action.Pass
            ? "Allow|Block" : "Block";
    }

    private static bool IsBlocked(DomainFilter filter, string domain, ushort type, ClientIdentity client)
    {
        var decision = filter.Decide(domain, type, client, out _, out _);
        return decision == DomainFilter.Action.Block || (decision == DomainFilter.Action.Pass &&
            client.Services is { } services && services.Blocks(domain, TimeProvider.System, out _));
    }
}
