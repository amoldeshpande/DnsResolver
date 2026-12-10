using System.Net;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

[TestClass]
public sealed class MemoryAndReverseLookupTests
{
    [TestMethod]
    public void PrivateReverseLookupRecognizesPrivateAndUniqueLocalPrefixes()
    {
        Assert.IsTrue(PrivateReverseLookup.IsPrivate("1.0.168.192.in-addr.arpa"));
        Assert.IsTrue(PrivateReverseLookup.IsPrivate("10.in-addr.arpa"));
        Assert.IsTrue(PrivateReverseLookup.IsPrivate("16.172.in-addr.arpa"));
        Assert.IsFalse(PrivateReverseLookup.IsPrivate("15.172.in-addr.arpa"));
        Assert.IsFalse(PrivateReverseLookup.IsPrivate("172.in-addr.arpa"));
        Assert.IsFalse(PrivateReverseLookup.IsPrivate("1.1.8.8.in-addr.arpa"));
        Assert.IsTrue(PrivateReverseLookup.IsPrivate("c.f.ip6.arpa"));
        Assert.IsTrue(PrivateReverseLookup.IsPrivate("d.f.ip6.arpa"));
        Assert.IsFalse(PrivateReverseLookup.IsPrivate("f.ip6.arpa"));
        Assert.IsFalse(PrivateReverseLookup.IsPrivate("8.b.d.0.1.0.0.2.ip6.arpa"));
        Assert.IsFalse(PrivateReverseLookup.IsPrivate("not-a-reverse-name"));
    }

    [TestMethod]
    public void PrivatePtrReturnsNxDomainLocally()
    {
        var filter = new DomainFilter(Array.Empty<string>(), NamedClients.Empty);
        var upstream = DnsUpstream.Plain(new IPEndPoint(IPAddress.Loopback, 1));
        var resolver = new Resolver(filter, [upstream], BlockingResponse.Default, TimeProvider.System,
            false, true);
        using var session = new DnsUpstreamSession();
        byte[] query = Query("1.0.168.192.in-addr.arpa", 12);
        Span<byte> response = stackalloc byte[512];

        int length = resolver.Resolve(query, response, session, false, false, null, IPAddress.Loopback);

        Assert.AreEqual(query.Length, length);
        Assert.AreEqual(3, response[3] & 15);
    }

    [TestMethod]
    public void SimpleSuffixOriginSharesTheStoredDomainString()
    {
        var filter = new DomainFilter(["||blocked.example^"], NamedClients.Empty);

        var client = new ClientIdentity(IPAddress.Loopback, null, 0, null, false, 0);
        DomainFilter.Action action = filter.Decide("sub.blocked.example", 1, client,
            out _, out RuleOrigin? origin);

        Assert.AreEqual(DomainFilter.Action.Block, action);
        Assert.IsNotNull(origin);
        Assert.AreSame(origin.Domain, origin.Text);
        Assert.AreEqual("||blocked.example^", origin.DisplayRule);
    }

    [TestMethod]
    public void SubscriptionMigrationMovesLegacyRulesToAnInstallationLocalFile()
    {
        string directory = Path.Combine(AppContext.BaseDirectory, "migration-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            Guid id = Guid.NewGuid();
            string rules = "||one.example^" + Environment.NewLine + "||two.example^";
            FilterLists.StoredList[] entries =
            [new(id, "https://example.test/list.txt", false, true, DateTimeOffset.UtcNow, null, rules, null, null)];

            Assert.IsTrue(FilterLists.MigrateRules(entries, directory));
            Assert.IsNull(entries[0].Rules);
            Assert.IsNotNull(entries[0].RulesFile);
            Assert.AreEqual(rules, File.ReadAllText(Path.Combine(directory, entries[0].RulesFile!)));
            Assert.AreEqual(2, FilterLists.Rules(entries, false, directory).Count());
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    private static byte[] Query(string name, ushort type)
    {
        using var packet = new MemoryStream();
        using var writer = new BinaryWriter(packet, Encoding.ASCII, true);
        writer.Write(new byte[] { 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 });
        foreach (string label in name.Split('.'))
        {
            byte[] bytes = Encoding.ASCII.GetBytes(label);
            writer.Write((byte)bytes.Length);
            writer.Write(bytes);
        }
        writer.Write((byte)0);
        writer.Write((byte)(type >> 8));
        writer.Write((byte)type);
        writer.Write((byte)0);
        writer.Write((byte)1);
        return packet.ToArray();
    }
}
