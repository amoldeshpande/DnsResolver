internal sealed class DnsTypeConstraint
{
    private static readonly Dictionary<string, ushort> Codes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["None"] = 0, ["A"] = 1, ["NS"] = 2, ["MD"] = 3, ["MF"] = 4,
        ["CNAME"] = 5, ["SOA"] = 6, ["MB"] = 7, ["MG"] = 8, ["MR"] = 9,
        ["NULL"] = 10, ["PTR"] = 12, ["HINFO"] = 13, ["MINFO"] = 14, ["MX"] = 15,
        ["TXT"] = 16, ["RP"] = 17, ["AFSDB"] = 18, ["X25"] = 19, ["ISDN"] = 20,
        ["RT"] = 21, ["SIG"] = 24, ["KEY"] = 25, ["PX"] = 26, ["GPOS"] = 27,
        ["AAAA"] = 28, ["LOC"] = 29, ["NXT"] = 30, ["EID"] = 31, ["NIMLOC"] = 32,
        ["SRV"] = 33, ["ATMA"] = 34, ["NAPTR"] = 35, ["KX"] = 36, ["CERT"] = 37,
        ["DNAME"] = 39, ["OPT"] = 41, ["APL"] = 42, ["DS"] = 43, ["SSHFP"] = 44,
        ["IPSECKEY"] = 45, ["RRSIG"] = 46, ["NSEC"] = 47, ["DNSKEY"] = 48, ["DHCID"] = 49,
        ["NSEC3"] = 50, ["NSEC3PARAM"] = 51, ["TLSA"] = 52, ["SMIMEA"] = 53, ["HIP"] = 55,
        ["NINFO"] = 56, ["RKEY"] = 57, ["TALINK"] = 58, ["CDS"] = 59, ["CDNSKEY"] = 60,
        ["OPENPGPKEY"] = 61, ["CSYNC"] = 62, ["ZONEMD"] = 63, ["SVCB"] = 64, ["HTTPS"] = 65,
        ["SPF"] = 99, ["UINFO"] = 100, ["UID"] = 101, ["GID"] = 102, ["UNSPEC"] = 103,
        ["NID"] = 104, ["L32"] = 105, ["L64"] = 106, ["LP"] = 107, ["EUI48"] = 108,
        ["EUI64"] = 109, ["NXNAME"] = 128, ["TKEY"] = 249, ["TSIG"] = 250, ["IXFR"] = 251,
        ["AXFR"] = 252, ["MAILB"] = 253, ["MAILA"] = 254, ["ANY"] = 255, ["URI"] = 256,
        ["CAA"] = 257, ["AVC"] = 258, ["AMTRELAY"] = 260, ["RESINFO"] = 261, ["TA"] = 32768,
        ["DLV"] = 32769, ["Reserved"] = 65535,
    };

    private readonly ushort[] included;
    private readonly ushort[] excluded;
    public string Key { get; }

    private DnsTypeConstraint(ushort[] included, ushort[] excluded)
    {
        this.included = included;
        this.excluded = excluded;
        Key = string.Join(',', included) + "|" + string.Join(',', excluded);
    }

    public bool Matches(ushort type) =>
        !excluded.AsSpan().Contains(type) && (included.Length == 0 || included.AsSpan().Contains(type));

    public static DnsTypeConstraint? Parse(string value)
    {
        var include = new List<ushort>();
        var exclude = new List<ushort>();
        foreach (string item in value.Split('|'))
        {
            bool negate = item.StartsWith('~');
            if (!Codes.TryGetValue(negate ? item[1..] : item, out ushort type))
                return null;
            (negate ? exclude : include).Add(type);
        }
        return new DnsTypeConstraint(include.Distinct().Order().ToArray(), exclude.Distinct().Order().ToArray());
    }
}
