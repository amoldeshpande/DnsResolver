using System.Buffers.Binary;

internal static class DnsPacket
{
    public static bool ReadQuestion(ReadOnlySpan<byte> packet, Span<char> name,
        out int nameLength, out int end)
    {
        nameLength = 0;
        end = 12;
        if (packet.Length < 17 || U16(packet[4..]) != 1)
            return false;

        while (end < packet.Length)
        {
            int label = packet[end++];
            if (label == 0)
            {
                end += 4;
                return end <= packet.Length;
            }

            if (label > 63 || end + label > packet.Length || nameLength + label + 1 > name.Length)
                return false;
            if (nameLength != 0)
                name[nameLength++] = '.';

            foreach (byte value in packet.Slice(end, label))
            {
                if (value is < 33 or > 126 or (byte)'.')
                    return false;
                name[nameLength++] = (char)value;
            }
            end += label;
        }

        return false;
    }

    public static int Error(Span<byte> packet, int end, byte code)
    {
        packet[2] = (byte)(0x80 | (packet[2] & 1));
        packet[3] = (byte)(0x80 | code);
        packet.Slice(6, 6).Clear();
        return end;
    }

    public static int[] CacheableRecords(ReadOnlySpan<byte> reply, int end, out uint ttl)
    {
        ttl = uint.MaxValue;
        if ((reply[2] & 2) != 0 || (reply[3] & 15) != 0 || U16(reply[6..]) == 0)
            return [];

        int count = U16(reply[6..]) + U16(reply[8..]) + U16(reply[10..]);
        if (count > (reply.Length - end) / 11)
            return [];

        var offsets = new int[count];
        for (int index = 0; index < count; index++)
        {
            if (!SkipName(reply, ref end) || end + 10 > reply.Length || U16(reply[end..]) == 41)
                return [];

            offsets[index] = end + 4;
            ttl = Math.Min(ttl, BinaryPrimitives.ReadUInt32BigEndian(reply[(end + 4)..]));
            end += 10 + U16(reply[(end + 8)..]);
            if (end > reply.Length)
                return [];
        }

        return end == reply.Length && ttl > 0 ? offsets : [];
    }

    public static bool SkipName(ReadOnlySpan<byte> packet, ref int offset)
    {
        while (offset < packet.Length)
        {
            int label = packet[offset++];
            if (label == 0)
                return true;
            if ((label & 0xc0) == 0xc0)
            {
                if (offset >= packet.Length ||
                    ((label & 0x3f) << 8 | packet[offset]) >= offset - 1)
                    return false;
                offset++;
                return true;
            }

            if (label > 63)
                return false;
            offset += label;
        }

        return false;
    }

    public static ushort U16(ReadOnlySpan<byte> data) => BinaryPrimitives.ReadUInt16BigEndian(data);

    public static bool SkipUncompressedName(ReadOnlySpan<byte> data, ref int offset)
    {
        int start = offset;
        while (offset < data.Length)
        {
            int label = data[offset++];
            if (label == 0)
                return offset - start <= 255;
            if (label > 63 || label > data.Length - offset || offset - start + label >= 255)
                return false;
            offset += label;
        }
        return false;
    }

    public static int ReadName(ReadOnlySpan<byte> message, ref int read, Span<byte> name)
    {
        int cursor = read;
        int length = 0;
        bool redirected = false;
        for (int steps = 0; steps < 128 && cursor < message.Length; steps++)
        {
            int label = message[cursor++];
            if ((label & 0xc0) == 0xc0)
            {
                if (cursor >= message.Length)
                    return 0;
                int next = ((label & 0x3f) << 8) | message[cursor++];
                if (next >= cursor - 2)
                    return 0;
                if (!redirected)
                    read = cursor;
                redirected = true;
                cursor = next;
                continue;
            }
            if (label > 63 || label > message.Length - cursor || label + 1 > name.Length - length)
                return 0;
            name[length++] = (byte)label;
            if (label == 0)
            {
                if (!redirected)
                    read = cursor;
                return length;
            }
            message.Slice(cursor, label).CopyTo(name[length..]);
            cursor += label;
            length += label;
        }
        return 0;
    }
    internal static bool WriteRecord(Span<byte> output, ref int offset, ReadOnlySpan<byte> owner,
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
