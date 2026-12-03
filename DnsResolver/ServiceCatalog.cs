internal static class ServiceCatalog
{
    private static readonly Dictionary<string, string[]> rules = Read();

    public static string[] Supported { get; } = rules.Keys.Order(StringComparer.OrdinalIgnoreCase).ToArray();

    public static string[] GetRules(string service)
    {
        if (service is null || !rules.TryGetValue(service, out string[]? entries))
            throw new ArgumentException($"Unsupported blocked service: {service}.");

        return entries;
    }

    private static Dictionary<string, string[]> Read()
    {
        using Stream stream = typeof(ServiceCatalog).Assembly.GetManifestResourceStream("ServiceCatalog.tsv")!;
        using var reader = new StreamReader(stream);
        var catalog = new Dictionary<string, string[]>(StringComparer.Ordinal);
        while (reader.ReadLine() is { } line)
        {
            string[] fields = line.Split('\t');
            catalog.Add(fields[1], fields[2..]);
        }
        return catalog;
    }
}
