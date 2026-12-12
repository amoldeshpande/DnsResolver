using System.Buffers.Binary;
using System.Net;

internal static class DomainCheck
{
    internal sealed record Request(string Domain, string? Client, ushort Type);
    internal sealed record Result(RecentQueries.Query Query, int ResponseCode, int Answers, string[] AddressAnswers);

    public static Result Run(Resolver resolver, Request request, IPAddress remote, RecentQueries recent)
    {
        string domain = request.Domain?.Trim().TrimEnd('.') ?? "";
        if (!DomainFilter.IsDomain(domain) || request.Type == 0)
            throw new ArgumentException("Enter a valid domain and DNS record type.");
        IPAddress client = remote;
        if (!string.IsNullOrWhiteSpace(request.Client) && !IPAddress.TryParse(request.Client.Trim(), out client!))
            throw new ArgumentException("Enter a valid client IP address.");

        byte[] name = RewriteRules.EncodeName(domain);
        Span<byte> query = stackalloc byte[12 + name.Length + 4];
        query.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(query, (ushort)Random.Shared.Next(65536));
        query[2] = 1;
        query[3] = 0x20; // Skip the shared cache while probing the upstream.
        query[5] = 1;
        name.CopyTo(query[12..]);
        BinaryPrimitives.WriteUInt16BigEndian(query[^4..], request.Type);
        query[^1] = 1;

        var capture = new RecentQueries(1, null);
        using var upstream = new DnsUpstreamSession();
        Span<byte> response = stackalloc byte[512];
        resolver.Resolve(query, response, upstream, false, false, capture, client);
        if ((response[2] & 2) != 0)
        {
            byte[] full = System.Buffers.ArrayPool<byte>.Shared.Rent(65535);
            try
            {
                resolver.Resolve(query, full.AsSpan(0, 65535), upstream, false, true, capture, client);
                return Read(full);
            }
            finally { System.Buffers.ArrayPool<byte>.Shared.Return(full); }
        }
        return Read(response);

        Result Read(ReadOnlySpan<byte> packet)
        {
            RecentQueries.Query entry = capture.Read()[0] with { DashboardCheck = true };
            recent.AddDashboardCheck(entry);
            return new Result(entry, packet[3] & 15, DnsPacket.U16(packet[6..]), ReadAddressAnswers(packet));
        }
    }

    private static string[] ReadAddressAnswers(ReadOnlySpan<byte> packet)
    {
        Span<char> name = stackalloc char[254];
        if (!DnsPacket.ReadQuestion(packet, name, out _, out int offset))
            return [];

        var addresses = new List<string>();
        int answerCount = DnsPacket.U16(packet[6..]);
        for (int index = 0; index < answerCount; index++)
        {
            if (!DnsPacket.SkipName(packet, ref offset) || offset + 10 > packet.Length)
                break;

            ushort type = DnsPacket.U16(packet[offset..]);
            ushort recordClass = DnsPacket.U16(packet[(offset + 2)..]);
            int dataLength = DnsPacket.U16(packet[(offset + 8)..]);
            int dataOffset = offset + 10;
            if (dataLength > packet.Length - dataOffset)
                break;
            if (recordClass == 1 && (type == 1 && dataLength == 4 || type == 28 && dataLength == 16))
                addresses.Add(new IPAddress(packet.Slice(dataOffset, dataLength)).ToString());
            offset = dataOffset + dataLength;
        }
        return addresses.ToArray();
    }
}
