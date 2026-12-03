using System.Buffers.Binary;

internal static class RewriteResponse
{
    private const uint RewriteTtl = 10;
    private static ReadOnlySpan<byte> QuestionOwner => [0xc0, 12];

    public static int Records(ReadOnlySpan<byte> query, Span<byte> response, int end,
        List<RewriteRules.Record> rules, bool tcp)
    {
        query[..end].CopyTo(response);
        DnsPacket.Error(response, end, 0);
        Span<byte> output = tcp ? response : response[..Math.Min(response.Length, 512)];
        ushort type = DnsPacket.U16(query[(end - 4)..]);
        int offset = end;
        ushort count = 0;
        var written = new HashSet<string>(StringComparer.Ordinal);
        foreach (RewriteRules.Record rule in rules)
        {
            if (rule.Type == 0 || rule.Type != type || !written.Add(rule.Value))
                continue;
            if (!Write(output, ref offset, QuestionOwner, rule.Type, RewriteTtl, rule.Data))
            {
                response[2] |= 2;
                break;
            }
            count++;
        }
        BinaryPrimitives.WriteUInt16BigEndian(response[6..], count);
        return offset;
    }

    public static int Alias(ReadOnlySpan<byte> query, Span<byte> response, int end,
        RewriteRules.Record alias, ReadOnlySpan<byte> upstream, int targetEnd, bool tcp)
    {
        query[..end].CopyTo(response);
        DnsPacket.Error(response, end, (byte)(upstream[3] & 15));
        response[2] |= (byte)(upstream[2] & 2);
        Span<byte> output = tcp ? response : response[..Math.Min(response.Length, 512)];
        int offset = end;
        if (!Write(output, ref offset, QuestionOwner, 5, RewriteTtl, alias.Data))
        {
            response[2] |= 2;
            return end;
        }

        int read = targetEnd;
        int answers = DnsPacket.U16(upstream[6..]);
        ushort count = 1;
        Span<byte> owner = stackalloc byte[255];
        Span<byte> target = stackalloc byte[255];
        for (int index = 0; index < answers; index++)
        {
            int ownerLength = DnsPacket.ReadName(upstream, ref read, owner);
            if (ownerLength == 0 || upstream.Length - read < 10)
                return DnsPacket.Error(response, end, 2);
            ushort type = DnsPacket.U16(upstream[read..]);
            ushort recordClass = DnsPacket.U16(upstream[(read + 2)..]);
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(upstream[(read + 4)..]);
            int size = DnsPacket.U16(upstream[(read + 8)..]);
            read += 10;
            if (size > upstream.Length - read)
                return DnsPacket.Error(response, end, 2);
            int next = read + size;
            if (recordClass != 1)
            {
                read = next;
                continue;
            }

            bool fits = true;
            if ((type == 1 && size == 4) || (type == 28 && size == 16))
                fits = Write(output, ref offset, owner[..ownerLength], type, ttl, upstream.Slice(read, size));
            else if (type is 64 or 65)
            {
                ReadOnlySpan<byte> data = upstream.Slice(read, size);
                int targetOffset = 2;
                if (!DnsPacket.SkipUncompressedName(data, ref targetOffset))
                    return DnsPacket.Error(response, end, 2);
                fits = Write(output, ref offset, owner[..ownerLength], type, ttl, data);
            }
            else if (type == 5)
            {
                int targetLength = DnsPacket.ReadName(upstream, ref read, target);
                if (targetLength == 0 || read != next)
                    return DnsPacket.Error(response, end, 2);
                fits = Write(output, ref offset, owner[..ownerLength], type, ttl, target[..targetLength]);
            }
            else
            {
                read = next;
                continue;
            }
            if (!fits)
            {
                response[2] |= 2;
                break;
            }
            count++;
            read = next;
        }
        BinaryPrimitives.WriteUInt16BigEndian(response[6..], count);
        return offset;
    }

    private static bool Write(Span<byte> output, ref int offset, ReadOnlySpan<byte> owner,
        ushort type, uint ttl, ReadOnlySpan<byte> data)
    {
        if (output.Length - offset < owner.Length + 10 + data.Length)
            return false;
        owner.CopyTo(output[offset..]);
        int header = offset + owner.Length;
        BinaryPrimitives.WriteUInt16BigEndian(output[header..], type);
        BinaryPrimitives.WriteUInt16BigEndian(output[(header + 2)..], 1);
        BinaryPrimitives.WriteUInt32BigEndian(output[(header + 4)..], ttl);
        BinaryPrimitives.WriteUInt16BigEndian(output[(header + 8)..], (ushort)data.Length);
        data.CopyTo(output[(header + 10)..]);
        offset = header + 10 + data.Length;
        return true;
    }
}
