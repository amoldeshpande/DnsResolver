using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

internal sealed class BlockingResponse
{
    internal sealed record BlockingSettings(string Mode, uint Ttl, string? Ipv4, string? Ipv6);

    public static BlockingSettings DefaultSettings { get; } = new("nxdomain", 10, null, null);
    public static BlockingResponse Default { get; } = new(DefaultSettings);

    private static ReadOnlySpan<byte> QuestionOwner => [0xc0, 12];
    private static ReadOnlySpan<byte> NegativeAuthority => "\u0009dnsfilter\u0007invalid\0\u000ahostmaster"u8;

    private readonly BlockingSettings settings;
    private readonly byte[]? ipv4;
    private readonly byte[]? ipv6;
    public bool UsesHostsAddresses => settings.Mode == "default";
    public uint Ttl => settings.Ttl;

    public BlockingResponse(BlockingSettings settings)
    {
        this.settings = settings;
        switch (settings.Mode)
        {
            case "nxdomain":
            case "refused":
                break;
            case "default":
            case "null_ip":
                ipv4 = new byte[4];
                ipv6 = new byte[16];
                break;
            case "custom_ip":
                ipv4 = ParseAddress(settings.Ipv4, AddressFamily.InterNetwork);
                ipv6 = ParseAddress(settings.Ipv6, AddressFamily.InterNetworkV6);
                break;
            default:
                throw new ArgumentException("Select a supported blocking response.");
        }
    }

    public int WriteHosts(ReadOnlySpan<byte> query, Span<byte> response, int end,
        IReadOnlyList<byte[]> addresses, bool tcp)
    {
        ushort type = DnsPacket.U16(query[(end - 4)..]);
        int width = type == 1 ? 4 : type == 28 ? 16 : 0;
        if (width == 0)
            return Write(query, response, end);

        query[..end].CopyTo(response);
        DnsPacket.Error(response, end, 0);
        Span<byte> output = tcp ? response : response[..Math.Min(response.Length, 512)];
        int offset = end;
        ushort count = 0;
        for (int index = 0; index < addresses.Count; index++)
        {
            byte[] address = addresses[index];
            if (address.Length != width)
                continue;
            if (!DnsPacket.WriteRecord(output, ref offset, QuestionOwner, type, settings.Ttl, address))
            {
                response[2] |= 2;
                break;
            }
            count++;
        }
        if (count == 0 && (response[2] & 2) == 0)
            return Write(query, response, end);

        BinaryPrimitives.WriteUInt16BigEndian(response[6..], count);
        return offset;
    }

    private static byte[] ParseAddress(string? text, AddressFamily family)
    {
        if (!IPAddress.TryParse(text, out IPAddress? address) || address.AddressFamily != family ||
            (family == AddressFamily.InterNetworkV6 && (address.ScopeId != 0 || address.IsIPv4MappedToIPv6)))
            throw new ArgumentException("Custom blocking requires a valid IPv4 address and IPv6 address without a scope.");
        return address.GetAddressBytes();
    }

    public int Write(ReadOnlySpan<byte> query, Span<byte> response, int end)
    {
        ushort type = DnsPacket.U16(query[(end - 4)..]);
        bool addressQuery = type is 1 or 28 or 65;
        byte code = addressQuery && settings.Mode == "nxdomain" ? (byte)3 :
            addressQuery && settings.Mode == "refused" ? (byte)5 : (byte)0;
        query[..end].CopyTo(response);
        DnsPacket.Error(response, end, code);

        int offset = end;
        byte[]? address = type == 1 ? ipv4 : type == 28 ? ipv6 : null;
        if (address is not null)
        {
            if (DnsPacket.WriteRecord(response, ref offset, QuestionOwner, type, settings.Ttl, address))
                response[7] = 1;
            else
                response[2] |= 2;
        }
        else if (code == 3 || (!addressQuery && settings.Mode != "null_ip"))
        {
            uint ttl = settings.Ttl == 0 ? 3600 : settings.Ttl;
            Span<byte> soa = stackalloc byte[NegativeAuthority.Length + 2 + 20];
            NegativeAuthority.CopyTo(soa);
            QuestionOwner.CopyTo(soa[NegativeAuthority.Length..]);
            Span<byte> timers = soa[(NegativeAuthority.Length + 2)..];
            BinaryPrimitives.WriteUInt32BigEndian(timers, 1);
            BinaryPrimitives.WriteUInt32BigEndian(timers[4..], 1800);
            BinaryPrimitives.WriteUInt32BigEndian(timers[8..], 900);
            BinaryPrimitives.WriteUInt32BigEndian(timers[12..], 604800);
            BinaryPrimitives.WriteUInt32BigEndian(timers[16..], 86400);
            if (DnsPacket.WriteRecord(response, ref offset, QuestionOwner, 6, ttl, soa))
                response[9] = 1;
            else
                response[2] |= 2;
        }
        return offset;
    }
}
