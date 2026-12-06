using System.Buffers;
using System.Buffers.Binary;

internal static class DnsResponseTransform
{
    // Rebuild the message so DNS compression pointers remain valid after IPv6 hints are removed.
    public static int RemoveIpv6Hints(Span<byte> packet, int length)
    {
        if (length < 12 || length > packet.Length)
            return length;

        byte[] buffer = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            ReadOnlySpan<byte> source = packet[..length];
            Span<byte> target = buffer.AsSpan(0, length);
            source[..12].CopyTo(target);
            int read = 12;
            int written = 12;
            bool removed = false;
            var names = new Dictionary<int, int>();

            int questions = DnsPacket.U16(source[4..]);
            for (int index = 0; index < questions; index++)
            {
                if (!CopyName(source, ref read, source.Length, target, ref written, names) ||
                    !CopyBytes(source, ref read, source.Length, 4, target, ref written))
                    return length;
            }

            for (int section = 0; section < 3; section++)
            {
                int records = DnsPacket.U16(source[(6 + section * 2)..]);
                for (int index = 0; index < records; index++)
                {
                    if (!CopyName(source, ref read, source.Length, target, ref written, names) ||
                        source.Length - read < 10 || target.Length - written < 10)
                        return length;

                    ushort type = DnsPacket.U16(source[read..]);
                    source.Slice(read, 8).CopyTo(target[written..]);
                    read += 8;
                    written += 8;
                    int lengthOffset = written;
                    int dataLength = DnsPacket.U16(source[read..]);
                    read += 2;
                    written += 2;
                    int dataEnd = read + dataLength;
                    if (dataEnd > source.Length)
                        return length;

                    int dataStart = written;
                    if (!CopyRecordData(source, ref read, dataEnd, target, ref written, names, type, ref removed) ||
                        read != dataEnd || written - dataStart > ushort.MaxValue)
                        return length;
                    BinaryPrimitives.WriteUInt16BigEndian(target[lengthOffset..], (ushort)(written - dataStart));
                }
            }

            if (read < source.Length && !CopyBytes(source, ref read, source.Length, source.Length - read, target, ref written))
                return length;
            if (!removed)
                return length;

            target[..written].CopyTo(packet);
            return written;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static bool CopyRecordData(ReadOnlySpan<byte> source, ref int read, int end,
        Span<byte> target, ref int written, Dictionary<int, int> names, ushort type, ref bool removed)
    {
        switch (type)
        {
            case 64:
            case 65:
                if (!CopyBytes(source, ref read, end, 2, target, ref written) ||
                    !CopyName(source, ref read, end, target, ref written, names))
                    return false;
                while (read < end)
                {
                    if (end - read < 4)
                        return false;
                    int parameterLength = DnsPacket.U16(source[(read + 2)..]);
                    if (parameterLength > end - read - 4)
                        return false;
                    if (DnsPacket.U16(source[read..]) == 6)
                    {
                        read += 4 + parameterLength;
                        removed = true;
                    }
                    else if (!CopyBytes(source, ref read, end, 4 + parameterLength, target, ref written))
                        return false;
                }
                return true;

            case 2:  // NS
            case 5:  // CNAME
            case 12: // PTR
            case 39: // DNAME
            case 30: // NXT
            case 47: // NSEC
                return CopyName(source, ref read, end, target, ref written, names) &&
                    CopyRemaining(source, ref read, end, target, ref written);

            case 6: // SOA
                return CopyName(source, ref read, end, target, ref written, names) &&
                    CopyName(source, ref read, end, target, ref written, names) &&
                    CopyRemaining(source, ref read, end, target, ref written);

            case 14: // MINFO
            case 17: // RP
            case 58: // TALINK
            case 107: // LP
                return CopyName(source, ref read, end, target, ref written, names) &&
                    CopyName(source, ref read, end, target, ref written, names) &&
                    CopyRemaining(source, ref read, end, target, ref written);

            case 15: // MX
            case 18: // AFSDB
            case 21: // RT
            case 36: // KX
                return CopyBytes(source, ref read, end, 2, target, ref written) &&
                    CopyName(source, ref read, end, target, ref written, names) &&
                    CopyRemaining(source, ref read, end, target, ref written);

            case 26: // PX
                return CopyBytes(source, ref read, end, 2, target, ref written) &&
                    CopyName(source, ref read, end, target, ref written, names) &&
                    CopyName(source, ref read, end, target, ref written, names) &&
                    CopyRemaining(source, ref read, end, target, ref written);

            case 33: // SRV
                return CopyBytes(source, ref read, end, 6, target, ref written) &&
                    CopyName(source, ref read, end, target, ref written, names) &&
                    CopyRemaining(source, ref read, end, target, ref written);

            case 35: // NAPTR
                if (!CopyBytes(source, ref read, end, 4, target, ref written))
                    return false;
                for (int index = 0; index < 3; index++)
                {
                    if (read >= end || !CopyBytes(source, ref read, end, source[read] + 1, target, ref written))
                        return false;
                }
                return CopyName(source, ref read, end, target, ref written, names) &&
                    CopyRemaining(source, ref read, end, target, ref written);

            case 24: // SIG
            case 46: // RRSIG
                return CopyBytes(source, ref read, end, 18, target, ref written) &&
                    CopyName(source, ref read, end, target, ref written, names) &&
                    CopyRemaining(source, ref read, end, target, ref written);

            default:
                return CopyRemaining(source, ref read, end, target, ref written);
        }
    }

    private static bool CopyName(ReadOnlySpan<byte> source, ref int read, int end,
        Span<byte> target, ref int written, Dictionary<int, int> names)
    {
        while (read < end)
        {
            int sourceLabel = read;
            byte label = source[read++];
            if ((label & 0xc0) == 0xc0)
            {
                if (read >= end || target.Length - written < 2)
                    return false;
                int pointer = ((label & 0x3f) << 8) | source[read++];
                if (pointer >= sourceLabel || !names.TryGetValue(pointer, out int targetPointer) || targetPointer > 0x3fff)
                    return false;
                names[sourceLabel] = written;
                target[written++] = (byte)(0xc0 | (targetPointer >> 8));
                target[written++] = (byte)targetPointer;
                return true;
            }

            if (label > 63 || label > end - read || target.Length - written < label + 1)
                return false;
            names[sourceLabel] = written;
            target[written++] = label;
            source.Slice(read, label).CopyTo(target[written..]);
            read += label;
            written += label;
            if (label == 0)
                return true;
        }
        return false;
    }

    private static bool CopyBytes(ReadOnlySpan<byte> source, ref int read, int end, int count,
        Span<byte> target, ref int written)
    {
        if (count < 0 || count > end - read || count > target.Length - written)
            return false;
        source.Slice(read, count).CopyTo(target[written..]);
        read += count;
        written += count;
        return true;
    }

    private static bool CopyRemaining(ReadOnlySpan<byte> source, ref int read, int end,
        Span<byte> target, ref int written) =>
        CopyBytes(source, ref read, end, end - read, target, ref written);
}
