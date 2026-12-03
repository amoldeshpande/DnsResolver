internal sealed class RecentQueries
{
    internal sealed record Query(DateTimeOffset Time, string Domain, string Client, string Decision, string? ClientName);

    private readonly Query?[] entries = new Query[1000];
    private long next;
    private long dropped;

    public long Dropped => Interlocked.Read(ref dropped);

    public void Add(string domain, ClientIdentity client, string decision)
    {
        if (!Monitor.TryEnter(entries))
        {
            Interlocked.Increment(ref dropped);
            return;
        }

        try
        {
            entries[(int)(next++ % entries.Length)] =
                new Query(DateTimeOffset.UtcNow, domain, client.Address.ToString(), decision, client.Name);
        }
        finally
        {
            Monitor.Exit(entries);
        }
    }

    public Query[] Read()
    {
        lock (entries)
        {
            int count = (int)Math.Min(next, entries.Length);
            var result = new Query[count];
            for (int index = 0; index < count; index++)
                result[index] = entries[(int)((next - 1 - index) % entries.Length)]!;
            return result;
        }
    }
}
