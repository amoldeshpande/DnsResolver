using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

internal static class ServiceBindingRewrite
{
    public static byte[]? Parse(string value)
    {
        string[] fields = value.Split(' ');
        if (fields.Length < 2 ||
            !ushort.TryParse(fields[0], NumberStyles.None, CultureInfo.InvariantCulture, out ushort priority))
            return null;

        string target = fields[1];
        bool root = target == ".";
        if (target.EndsWith('.'))
            target = target[..^1];
        if (!root && !DomainFilter.IsDomain(target))
            return null;

        var parameters = new SortedDictionary<ushort, string>();
        for (int index = 2; index < fields.Length; index++)
        {
            string[] pair = fields[index].Split('=');
            if (pair.Length != 2)
                return null;
            ushort? key = pair[0] == "dohpath" ? (ushort)7 : Key(pair[0]);
            if (key is ushort number)
                parameters[number] = pair[1];
        }

        using var wire = new MemoryStream();
        wire.Write(UInt16(priority));
        wire.Write(root ? [0] : RewriteRules.EncodeName(target.ToLowerInvariant()));
        Span<byte> header = stackalloc byte[4];
        foreach (var entry in parameters)
        {
            byte[]? data = Parameter(entry.Key, entry.Value);
            if (data is null)
                continue;
            if (wire.Length + header.Length + data.Length > ushort.MaxValue)
                return null;
            BinaryPrimitives.WriteUInt16BigEndian(header, entry.Key);
            BinaryPrimitives.WriteUInt16BigEndian(header[2..], (ushort)data.Length);
            wire.Write(header);
            wire.Write(data);
        }
        return wire.ToArray();
    }

    private static ushort? Key(string name) => name switch
    {
        "mandatory" => 0, "alpn" => 1, "no-default-alpn" => 2, "port" => 3,
        "ipv4hint" => 4, "ech" => 5, "ipv6hint" => 6, _ => null
    };

    private static byte[]? Parameter(ushort key, string value)
    {
        switch (key)
        {
            case 0:
                return Key(value) is ushort required ? UInt16(required) : null;
            case 1:
                int length = Encoding.UTF8.GetByteCount(value);
                if (length > byte.MaxValue)
                    return null;
                var alpn = new byte[length + 1];
                alpn[0] = (byte)length;
                Encoding.UTF8.GetBytes(value, alpn.AsSpan(1));
                return alpn;
            case 2:
                return [];
            case 3:
                return ushort.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out ushort port)
                    ? UInt16(port) : null;
            case 4:
            case 6:
                if (!IPAddress.TryParse(value, out IPAddress? address))
                    return null;
                if (key == 4 && address.IsIPv4MappedToIPv6)
                    address = address.MapToIPv4();
                return key == 4
                    ? address.AddressFamily == AddressFamily.InterNetwork ? address.GetAddressBytes() : null
                    : address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId == 0 &&
                        !address.IsIPv4MappedToIPv6 ? address.GetAddressBytes() : null;
            case 5:
                if (value.Contains('='))
                    return null;
                try { return Convert.FromBase64String(value.PadRight((value.Length + 3) & ~3, '=')); }
                catch (FormatException) { return null; }
            case 7:
                return Encoding.UTF8.GetBytes(value);
            default:
                return null;
        }
    }

    private static byte[] UInt16(ushort value) => [(byte)(value >> 8), (byte)value];
}
