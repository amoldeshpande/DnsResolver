using System.Buffers.Binary;

internal sealed class AnswerCache
{
    private sealed record Entry(byte[] Key, byte[] Reply, int[] Offsets, long Created, uint Ttl, long Verdict)
    {
        public long LastAccess = Created;
        // The low bit records a block; the remaining bits identify the filter snapshot.
        public long Inspected = Verdict;
    }

    private const int Ways = 4;
    private readonly Entry?[] entries = new Entry[16384];

    public int Read(ReadOnlySpan<byte> request, Span<byte> response, int questionEnd,
        DomainFilter filter, long generation, bool skipFilter, ClientIdentity client, bool capture, out QueryReason? reason)
    {
        reason = null;
        ReadOnlySpan<byte> key = request[2..];
        long now = Environment.TickCount64;
        int start = Bucket(key);
        for (int index = start; index < start + Ways; index++)
        {
            Entry? entry = Volatile.Read(ref entries[index]);
            if (entry is null || !key.SequenceEqual(entry.Key))
                continue;

            long age = (now - entry.Created) / 1000;
            if (age >= entry.Ttl)
                continue;

            if (now - Volatile.Read(ref entry.LastAccess) >= 100)
                Volatile.Write(ref entry.LastAccess, now);

            if (!skipFilter)
            {
                if (filter.HasClientRules)
                {
                    // Cached wire data is shared, but the client-specific verdict is not.
                    if (ResponseFilter.Blocks(filter, entry.Reply, questionEnd, client, capture, out reason))
                        return -1;
                }
                else
                {
                    long verdict = Volatile.Read(ref entry.Inspected);
                    if ((verdict & ~1L) != generation)
                    {
                        bool blocked = ResponseFilter.Blocks(filter, entry.Reply, questionEnd, client, capture, out reason);
                        verdict = generation | (blocked ? 1L : 0L);
                        Volatile.Write(ref entry.Inspected, verdict);
                    }
                    if ((verdict & 1L) != 0)
                    {
                        if (capture && reason is null)
                            ResponseFilter.Blocks(filter, entry.Reply, questionEnd, client, true, out reason);
                        return -1;
                    }
                }
            }

            entry.Reply.CopyTo(response);
            request[..2].CopyTo(response);
            foreach (int offset in entry.Offsets)
            {
                uint ttl = BinaryPrimitives.ReadUInt32BigEndian(response[offset..]);
                BinaryPrimitives.WriteUInt32BigEndian(response[offset..], ttl - (uint)age);
            }
            return entry.Reply.Length;
        }
        return 0;
    }

    public void Store(ReadOnlySpan<byte> request, ReadOnlySpan<byte> reply, int questionEnd, long verdict)
    {
        int[] offsets = DnsPacket.CacheableRecords(reply, questionEnd, out uint ttl);
        if (offsets.Length == 0)
            return;

        ReadOnlySpan<byte> key = request[2..];
        long now = Environment.TickCount64;
        long oldest = long.MaxValue;
        int start = Bucket(key);
        int slot = start;
        for (int index = start; index < start + Ways; index++)
        {
            Entry? entry = Volatile.Read(ref entries[index]);
            if (entry is null || key.SequenceEqual(entry.Key) ||
                (now - entry.Created) / 1000 >= entry.Ttl)
            {
                slot = index;
                break;
            }

            long accessed = Volatile.Read(ref entry.LastAccess);
            if (accessed < oldest)
            {
                slot = index;
                oldest = accessed;
            }
        }
        Volatile.Write(ref entries[slot],
            new Entry(key.ToArray(), reply.ToArray(), offsets, now, ttl, verdict));
    }

    private int Bucket(ReadOnlySpan<byte> key)
    {
        var hash = new HashCode();
        hash.AddBytes(key);
        return (hash.ToHashCode() & (entries.Length / Ways - 1)) * Ways;
    }
}
