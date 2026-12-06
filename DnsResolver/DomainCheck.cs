using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

internal static class DomainCheck
{
    internal sealed record Request(string Domain, string? Client, ushort Type);
    internal sealed record Result(RecentQueries.Query Query, int ResponseCode, int Answers);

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
        Socket? udp = null;
        Span<byte> response = stackalloc byte[512];
        try
        {
            resolver.Resolve(query, response, ref udp, false, false, capture, client);
            if ((response[2] & 2) != 0)
            {
                byte[] full = System.Buffers.ArrayPool<byte>.Shared.Rent(65535);
                try
                {
                    resolver.Resolve(query, full.AsSpan(0, 65535), ref udp, false, true, capture, client);
                    return Read(full);
                }
                finally { System.Buffers.ArrayPool<byte>.Shared.Return(full); }
            }
            return Read(response);
        }
        finally { udp?.Dispose(); }

        Result Read(ReadOnlySpan<byte> packet)
        {
            RecentQueries.Query entry = capture.Read()[0] with { DashboardCheck = true };
            recent.AddDashboardCheck(entry);
            return new Result(entry, packet[3] & 15, DnsPacket.U16(packet[6..]));
        }
    }
}
