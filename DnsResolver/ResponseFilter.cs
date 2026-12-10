using System.Net;

internal static class ResponseFilter
{
    public static bool Blocks(DomainFilter filter, ReadOnlySpan<byte> message, int offset, ClientIdentity client,
        bool capture, out QueryReason? reason)
    {
        reason = null;
        int count = DnsPacket.U16(message[6..]);
        Span<byte> wire = stackalloc byte[255];
        Span<char> name = stackalloc char[253];
        for (int index = 0; index < count; index++)
        {
            if (!DnsPacket.SkipName(message, ref offset) || message.Length - offset < 10)
                return false;

            ushort type = DnsPacket.U16(message[offset..]);
            ushort recordClass = DnsPacket.U16(message[(offset + 2)..]);
            int size = DnsPacket.U16(message[(offset + 8)..]);
            offset += 10;
            if (size > message.Length - offset)
                return false;

            int next = offset + size;
            if (recordClass == 1)
            {
                if (type == 5)
                {
                    int target = offset;
                    int length = DnsPacket.ReadName(message, ref target, wire);
                    if (length > 1 && target == next)
                    {
                        int nameLength = CopyName(wire[..length], name);
                        if (nameLength > 0 && BlocksValue(filter, name[..nameLength], 5, client, capture, "CNAME", out reason))
                            return true;
                    }
                }
                else if (filter.HasAddressBlocks)
                {
                    ReadOnlySpan<byte> data = message.Slice(offset, size);
                    bool blocked = type switch
                    {
                        1 when size == 4 => BlocksAddress(filter, data, name, type, client, capture, "IPv4 address", out reason),
                        28 when size == 16 => BlocksAddress(filter, data, name, type, client, capture, "IPv6 address", out reason),
                        65 => BlocksHttpsHints(filter, data, name, client, capture, out reason),
                        _ => false
                    };
                    if (blocked)
                        return true;
                }
            }
            offset = next;
        }
        return false;
    }

    private static bool BlocksHttpsHints(DomainFilter filter, ReadOnlySpan<byte> data, Span<char> name, ClientIdentity client,
        bool capture, out QueryReason? reason)
    {
        reason = null;
        // TargetName is an uncompressed DNS name between the priority and SvcParams.
        int offset = 2;
        if (!DnsPacket.SkipUncompressedName(data, ref offset))
            return false;

        while (data.Length - offset >= 4)
        {
            int key = DnsPacket.U16(data[offset..]);
            int length = DnsPacket.U16(data[(offset + 2)..]);
            offset += 4;
            if (length > data.Length - offset)
                return false;

            int width = key switch { 4 => 4, 6 => 16, _ => 0 };
            if (width > 0 && length % width == 0)
            {
                int end = offset + length;
                for (int address = offset; address < end; address += width)
                {
                    if (BlocksAddress(filter, data.Slice(address, width), name, 65, client, capture,
                        width == 4 ? "HTTPS IPv4 hint" : "HTTPS IPv6 hint", out reason))
                        return true;
                }
            }
            offset += length;
        }
        return false;
    }

    private static bool BlocksAddress(DomainFilter filter, ReadOnlySpan<byte> address, Span<char> name, ushort type,
        ClientIdentity client, bool capture, string answerType, out QueryReason? reason)
    {
        int length = address.Length == 4 ? FormatIpv4(address, name) : FormatIpv6(address, name);
        return BlocksValue(filter, name[..length], type, client, capture, answerType, out reason);
    }

    private static bool BlocksValue(DomainFilter filter, ReadOnlySpan<char> value, ushort type, ClientIdentity client,
        bool capture, string answerType, out QueryReason? reason)
    {
        reason = null;
        if (filter.IsAllowlisted(value, type, client, out _) ||
            filter.Decide(value, type, client, out _, out RuleOrigin? origin) != DomainFilter.Action.Block)
            return false;
        if (capture && origin is not null)
            reason = new QueryReason(origin.Source, origin.DisplayRule, new string(value), answerType);
        return true;
    }

    private static int CopyName(ReadOnlySpan<byte> wire, Span<char> name)
    {
        int written = 0;
        for (int index = 0; wire[index] != 0;)
        {
            if (written > 0)
                name[written++] = '.';
            int size = wire[index++];
            for (int end = index + size; index < end; index++)
            {
                byte value = wire[index];
                if (value is < 33 or > 126 or (byte)'.')
                    return 0;
                name[written++] = (char)value;
            }
        }
        return written;
    }

    private static int FormatIpv4(ReadOnlySpan<byte> address, Span<char> name)
    {
        int offset = 0;
        foreach (byte value in address)
        {
            if (offset > 0)
                name[offset++] = '.';
            value.TryFormat(name[offset..], out int written, default, System.Globalization.CultureInfo.InvariantCulture);
            offset += written;
        }
        return offset;
    }

    private static int FormatIpv6(ReadOnlySpan<byte> address, Span<char> name) =>
        new IPAddress(address).TryFormat(name, out int written) ? written : 0;
}
