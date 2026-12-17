using Microsoft.Data.Sqlite;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Text.Json;

[TestClass]
public sealed class SqliteActivityTests
{
    private string directory = "";

    [TestInitialize]
    public void CreateDirectory()
    {
        directory = Path.Combine(Path.GetTempPath(), "DnsResolver.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
    }

    [TestCleanup]
    public void RemoveDirectory()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(directory))
            Directory.Delete(directory, true);
    }

    [TestMethod]
    public void ExistingCountsRemainUnattributedAfterSchemaUpgrade()
    {
        DateTime hour = CurrentHour();
        using (var store = new SqliteActivityStore(directory))
            store.Write(Guid.NewGuid(), [Delta(hour, "192.0.2.10", "old.example", "Blocked", 7)]);
        SqliteConnection.ClearAllPools();
        using (var connection = new SqliteConnection($"Data Source={Path.Combine(directory, "activity.db")}"))
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "DROP TABLE BlockAttribution; PRAGMA user_version=1;";
            command.ExecuteNonQuery();
        }
        using var upgraded = new SqliteActivityStore(directory);
        DashboardStatistics.Activity activity = upgraded.Last24Hours();
        Assert.AreEqual(7L, activity.Blocked);
        Assert.AreEqual("Unattributed", activity.BlockAttribution.Single().Name);
        Assert.AreEqual(7L, activity.BlockAttribution.Single().Value);
    }

    [TestMethod]
    public void BlockAttributionPersistsWinningSourcesAndIncludesUnknownCounts()
    {
        using (var statistics = new DashboardStatistics(directory))
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var reason = new QueryReason("https://lists.example/ads.txt", null, null, null);
            var query = new RecentQueries.Query(now, "ads.example", "192.0.2.10", "Blocked", null, reason, false, 1, null);
            statistics.Record(query);
            statistics.Record(query);
            statistics.Record(query with { Decision = "Blocked service", Reason = new QueryReason("Service", null, null, null) });
            statistics.Record(query with { Reason = null });
            statistics.Record(query with { Decision = "Allowed" });
            statistics.Flush(now.UtcDateTime);
            statistics.Flush(now.UtcDateTime);
        }

        using var reopened = new SqliteActivityStore(Path.Combine(directory, "statistics"));
        DashboardStatistics.Activity activity = reopened.Last24Hours();
        Assert.AreEqual(4L, activity.Blocked);
        Assert.AreEqual(2L, activity.BlockAttribution.Single(static item => item.Name == "https://lists.example/ads.txt").Value);
        Assert.AreEqual(1L, activity.BlockAttribution.Single(static item => item.Name == "Service").Value);
        Assert.AreEqual(1L, activity.BlockAttribution.Single(static item => item.Name == "Unattributed").Value);
    }

    [TestMethod]
    public void BlockAttributionSurvivesBatchRetryAndExpiresWithCounts()
    {
        using var store = new SqliteActivityStore(directory);
        DateTime hour = CurrentHour();
        var delta = Delta(hour, "192.0.2.10", "ads.example", "Blocked", 5) with { BlockSource = "list" };
        Guid batch = Guid.NewGuid();
        store.Write(batch, [delta]);
        store.Write(batch, [delta]);
        Assert.AreEqual(5L, store.Last24Hours().BlockAttribution.Single().Value);
        store.Maintain(hour.AddHours(1));
        Assert.AreEqual(0, store.Last24Hours().BlockAttribution.Length);
    }

    [TestMethod]
    public void ClientActivityShowsDomainsRankedByBlockedCount()
    {
        DateTime hour = CurrentHour();
        var activity = new DashboardStatistics.Breakdown(30, 9,
        [
            new DashboardStatistics.Group(["allowed.example"], 20, 0),
            new DashboardStatistics.Group(["alpha.example"], 7, 3),
            new DashboardStatistics.Group(["beta.example"], 3, 6)
        ]);
        string page = Dashboard.ClientActivityPage("192.0.2.10", null, activity, hour.AddHours(-23), hour);
        int start = page.IndexOf("id=\"blocked-domains\"", StringComparison.Ordinal);
        int end = page.IndexOf("Domains queried", start, StringComparison.Ordinal);
        Assert.IsTrue(start >= 0 && end > start);
        string panel = page[start..end];
        int beta = panel.IndexOf("beta.example", StringComparison.Ordinal);
        int alpha = panel.IndexOf("alpha.example", StringComparison.Ordinal);
        Assert.IsTrue(beta >= 0 && alpha > beta);
        Assert.IsFalse(panel.Contains("allowed.example", StringComparison.Ordinal));
    }

    [TestMethod]
    public void BlockedDistributionsRankDomainsAndClientsAndFilterByDomain()
    {
        DateTime hour = CurrentHour().AddHours(-1);
        using (var store = new SqliteActivityStore(Path.Combine(directory, "statistics")))
        {
            store.Write(Guid.NewGuid(),
            [
                Delta(hour, "192.0.2.10", "alpha.example", "Forwarded", 100),
                Delta(hour, "192.0.2.10", "alpha.example", "Blocked", 4),
                Delta(hour, "192.0.2.10", "beta.example", "Blocked service", 6),
                Delta(hour, "192.0.2.11", "alpha.example", "Blocked by upstream answer", 5),
                Delta(hour, "192.0.2.12", "gamma.example", "Forwarded", 20)
            ]);
            CollectionAssert.AreEqual(new[] { "alpha.example", "beta.example" },
                store.Last24Hours().TopBlockedDomains.Select(static item => item.Name).ToArray());
        }

        using var statistics = new DashboardStatistics(directory);
        DashboardStatistics.BlockedDistribution all = statistics.BlockedActivity(null);
        Assert.AreEqual(15L, all.Total);
        Assert.AreEqual("192.0.2.10", all.Clients[0].Client);
        Assert.AreEqual(10L, all.Clients[0].Total);
        Assert.AreEqual("beta.example", all.Clients[0].Domain);
        Assert.AreEqual(6L, all.Clients[0].DomainCount);

        DashboardStatistics.BlockedDistribution domain = statistics.BlockedActivity("alpha.example");
        Assert.AreEqual(9L, domain.Total);
        Assert.AreEqual("192.0.2.11", domain.Clients[0].Client);
        Assert.AreEqual(5L, domain.Clients[0].Total);
        Assert.AreEqual(0L, statistics.BlockedActivity("missing.example").Total);
    }

    [TestMethod]
    public void ClientFilterGroupsDomainsAndCountsBlockedDecisions()
    {
        using var store = new SqliteActivityStore(directory);
        DateTime hour = CurrentHour();
        store.Write(Guid.NewGuid(),
        [
            Delta(hour, "192.0.2.10", "alpha.example", "Forwarded", 6),
            Delta(hour, "192.0.2.10", "alpha.example", "Blocked", 4),
            Delta(hour, "192.0.2.10", "beta.example", "Blocked service", 2),
            Delta(hour, "192.0.2.11", "alpha.example", "Blocked by upstream answer", 3)
        ]);

        DashboardStatistics.Breakdown result = store.Query(Filter(hour, hour, "192.0.2.10",
            [DashboardStatistics.Dimension.Domain]));

        Assert.AreEqual(12L, result.Queries);
        Assert.AreEqual(6L, result.Blocked);
        CollectionAssert.AreEqual(new[] { "alpha.example", "beta.example" },
            result.Groups.Select(static group => group.Values[0]).ToArray());
        Assert.AreEqual(10L, result.Groups[0].Queries);
        Assert.AreEqual(4L, result.Groups[0].Blocked);
        Assert.AreEqual(2L, result.Groups[1].Queries);
        Assert.AreEqual(2L, result.Groups[1].Blocked);
    }

    [TestMethod]
    public void QueryCanGroupBySeveralDimensionsAndFilterByDomain()
    {
        using var store = new SqliteActivityStore(directory);
        DateTime hour = CurrentHour();
        store.Write(Guid.NewGuid(),
        [
            Delta(hour, "192.0.2.10", "alpha.example", "Forwarded", 6),
            Delta(hour, "192.0.2.10", "alpha.example", "Blocked", 4),
            Delta(hour, "192.0.2.10", "beta.example", "Blocked service", 2)
        ]);

        var filter = Filter(hour, hour, "192.0.2.10",
            [DashboardStatistics.Dimension.Domain, DashboardStatistics.Dimension.Decision]) with
        { Domain = "alpha.example" };
        DashboardStatistics.Breakdown result = store.Query(filter);

        Assert.AreEqual(10L, result.Queries);
        Assert.AreEqual(4L, result.Blocked);
        Assert.AreEqual(2, result.Groups.Length);
        Assert.IsTrue(result.Groups.Any(static group => group.Values.SequenceEqual(["alpha.example", "Forwarded"]) &&
            group.Queries == 6 && group.Blocked == 0));
        Assert.IsTrue(result.Groups.Any(static group => group.Values.SequenceEqual(["alpha.example", "Blocked"]) &&
            group.Queries == 4 && group.Blocked == 4));
    }

    [TestMethod]
    public void QueryGroupsByEachStoredDimensionIncludingHourAndRecordType()
    {
        using var store = new SqliteActivityStore(directory);
        DateTime hour = CurrentHour();
        var delta = Delta(hour, "192.0.2.10", "alpha.example", "Forwarded", 3) with { Type = 65 };
        store.Write(Guid.NewGuid(), [delta]);

        foreach (DashboardStatistics.Dimension dimension in Enum.GetValues<DashboardStatistics.Dimension>())
        {
            DashboardStatistics.Breakdown result = store.Query(Filter(hour, hour, null, [dimension]));
            Assert.AreEqual(3L, result.Queries, dimension.ToString());
            Assert.AreEqual(1, result.Groups.Length, dimension.ToString());
            Assert.IsTrue(result.Groups[0].Values[0].Length > 0, dimension.ToString());
        }
    }

    [TestMethod]
    public void QueryTreatsClientAndDomainValuesAsData()
    {
        using var store = new SqliteActivityStore(directory);
        DateTime hour = CurrentHour();
        store.Write(Guid.NewGuid(), [Delta(hour, "192.0.2.10", "alpha.example", "Forwarded", 5)]);

        var filter = Filter(hour, hour, "192.0.2.10' OR 1=1 --", [DashboardStatistics.Dimension.Domain]);
        DashboardStatistics.Breakdown result = store.Query(filter);

        Assert.AreEqual(0L, result.Queries);
        Assert.AreEqual(0, result.Groups.Length);
    }

    [TestMethod]
    public void QueryRejectsInvalidTimeRangesAndGroupingFields()
    {
        using var store = new SqliteActivityStore(directory);
        DateTime hour = CurrentHour();

        Assert.Throws<ArgumentException>(() => store.Query(Filter(hour.AddHours(1), hour, null,
            [DashboardStatistics.Dimension.Domain])));
        Assert.Throws<ArgumentException>(() => store.Query(Filter(DateTime.SpecifyKind(hour, DateTimeKind.Local),
            hour, null, [DashboardStatistics.Dimension.Domain])));
        Assert.Throws<ArgumentException>(() => store.Query(Filter(hour, hour, null, [])));
        Assert.Throws<ArgumentException>(() => store.Query(Filter(hour, hour, null,
            [DashboardStatistics.Dimension.Domain, DashboardStatistics.Dimension.Domain])));
    }

    [TestMethod]
    public void RetryingSameBatchDoesNotDoubleCountAndNewBatchAddsCounts()
    {
        using var store = new SqliteActivityStore(directory);
        DateTime hour = CurrentHour();
        Guid firstBatch = Guid.NewGuid();
        SqliteActivityStore.Delta first = Delta(hour, "192.0.2.10", "alpha.example", "Forwarded", 5);
        store.Write(firstBatch, [first]);
        store.Write(firstBatch, [first]);
        store.Write(Guid.NewGuid(), [first with { Count = 2 }]);

        DashboardStatistics.Breakdown result = store.Query(Filter(hour, hour, "192.0.2.10",
            [DashboardStatistics.Dimension.Domain]));

        Assert.AreEqual(7L, result.Queries);
        Assert.AreEqual(1, result.Groups.Length);
        Assert.AreEqual(7L, result.Groups[0].Queries);
    }

    [TestMethod]
    public void CommittedCountsRemainAvailableAfterStoreReopens()
    {
        DateTime hour = CurrentHour();
        using (var store = new SqliteActivityStore(directory))
            store.Write(Guid.NewGuid(), [Delta(hour, "192.0.2.10", "alpha.example", "Blocked", 9)]);

        using var reopened = new SqliteActivityStore(directory);
        DashboardStatistics.Breakdown result = reopened.Query(Filter(hour, hour, "192.0.2.10",
            [DashboardStatistics.Dimension.Domain]));

        Assert.AreEqual(9L, result.Queries);
        Assert.AreEqual(9L, result.Blocked);
    }

    [TestMethod]
    public void RetentionRemovesOlderBucketsAndKeepsTheCutoffBucket()
    {
        using var store = new SqliteActivityStore(directory);
        DateTime cutoff = CurrentHour().AddDays(-1);
        store.Write(Guid.NewGuid(),
        [
            Delta(cutoff.AddHours(-1), "192.0.2.10", "old.example", "Forwarded", 2),
            Delta(cutoff, "192.0.2.10", "keep.example", "Forwarded", 3)
        ]);

        store.Maintain(cutoff);
        DashboardStatistics.Breakdown result = store.Query(Filter(cutoff.AddHours(-1), cutoff,
            "192.0.2.10", [DashboardStatistics.Dimension.Domain]));

        Assert.AreEqual(3L, result.Queries);
        Assert.AreEqual("keep.example", result.Groups.Single().Values[0]);
    }

    [TestMethod]
    public void Last24HoursTotalsIncludeBlockedQueriesAndClients()
    {
        using var store = new SqliteActivityStore(directory);
        DateTime hour = CurrentHour();
        store.Write(Guid.NewGuid(),
        [
            Delta(hour, "192.0.2.10", "alpha.example", "Forwarded", 6),
            Delta(hour, "192.0.2.10", "alpha.example", "Blocked", 4),
            Delta(hour, "192.0.2.11", "beta.example", "Blocked service", 2)
        ]);

        DashboardStatistics.Activity result = store.Last24Hours();

        Assert.AreEqual(12L, result.Total);
        Assert.AreEqual(6L, result.Blocked);
        Assert.AreEqual(2, result.ActiveClients);
        Assert.AreEqual(12L, result.Hours[^1].Value);
        Assert.AreEqual(6L, result.Hours[^1].Blocked);
        Assert.AreEqual("192.0.2.10", result.TopClients[0].Name);
    }

    [TestMethod]
    public void StatisticsCollectAndFlushGroupedActivityWithoutStoringDashboardChecks()
    {
        using var statistics = new DashboardStatistics(directory);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        statistics.Record(new RecentQueries.Query(now, "ALPHA.EXAMPLE.", "192.0.2.10", "Blocked",
            null, null, false, 1, "1.1.1.1"));
        statistics.Record(new RecentQueries.Query(now, "ALPHA.EXAMPLE.", "192.0.2.10", "Forwarded",
            null, null, true, 1, "1.1.1.1"));
        statistics.Flush(DateTime.UtcNow);
        DateTime hour = CurrentHour();

        DashboardStatistics.Breakdown result = statistics.Query(Filter(hour, hour, "192.0.2.10",
            [DashboardStatistics.Dimension.Domain]));

        Assert.AreEqual(1L, result.Queries);
        Assert.AreEqual(1L, result.Blocked);
        Assert.AreEqual("alpha.example", result.Groups.Single().Values[0]);
    }

    [TestMethod]
    public void LegacyJsonStatisticsAreDiscardedWhenSqliteStoreStarts()
    {
        string legacy = Path.Combine(directory, "2026-01-02.json");
        string temporary = Path.Combine(directory, "interrupted.tmp");
        File.WriteAllText(legacy, "old statistics");
        File.WriteAllText(temporary, "partial snapshot");

        using var store = new SqliteActivityStore(directory);

        Assert.IsFalse(File.Exists(legacy));
        Assert.IsFalse(File.Exists(temporary));
        Assert.IsTrue(File.Exists(Path.Combine(directory, "activity.db")));
    }

    [TestMethod]
    public void ClientDetailPageShowsBlockedBreakdownAndEscapesDomainNames()
    {
        var activity = new DashboardStatistics.Breakdown(5, 2,
        [new DashboardStatistics.Group(["unsafe&<domain>.example"], 5, 2)]);
        DateTime through = CurrentHour();
        string page = Dashboard.ClientActivityPage("192.0.2.10", null, activity, through.AddHours(-23), through);

        StringAssert.Contains(page, "192.0.2.10");
        StringAssert.Contains(page, "unsafe&amp;&lt;domain&gt;.example");
        StringAssert.Contains(page, "Blocked share");
        StringAssert.Contains(page, "40.0%");
        StringAssert.Contains(page, "Back to overview");
    }

    [TestMethod]
    public void MostActiveClientsLinkToTheirDetailPage()
    {
        string panel = Dashboard.RankedPanel("Most active clients",
            [new DashboardStatistics.Count("2001:db8::1", 5)], "clients");

        StringAssert.Contains(panel, "/dashboard/client-activity?client=2001%3Adb8%3A%3A1");
        StringAssert.Contains(panel, "View domains queried by 2001:db8::1");
    }

    [TestMethod]
    public void StartupFailureLogsTheStageAndFullException()
    {
        File.WriteAllText(Path.Combine(directory, "listeners.json"), "not json");

        Assert.Throws<JsonException>(() => ServiceApp.Run(directory, CancellationToken.None, false));

        string log = Directory.GetFiles(Path.Combine(directory, "logs"), "service-*.log")
            .Select(File.ReadAllText).Single();
        StringAssert.Contains(log, "Resolver startup or runtime failed");
        StringAssert.Contains(log, "Stage: load listener settings");
        StringAssert.Contains(log, "JsonException");
        StringAssert.Contains(log, Environment.NewLine + "    ");
    }

    [TestMethod]
    public void FailureBeforeLoggerStartsWritesStartupErrorFile()
    {
        File.WriteAllText(Path.Combine(directory, "statistics"), "not a directory");

        Assert.Throws<IOException>(() => ServiceApp.Run(directory, CancellationToken.None, false));

        string startupError = File.ReadAllText(Path.Combine(directory, "startup-error.txt"));
        StringAssert.Contains(startupError, "Startup failed before the service logger was ready");
        StringAssert.Contains(startupError, "IOException");
    }

    private static DateTime CurrentHour()
    {
        DateTime now = DateTime.UtcNow;
        return new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc);
    }

    private static SqliteActivityStore.Delta Delta(DateTime hour, string client, string domain,
        string decision, long count) => new(hour, client, domain, 1, decision, "Upstream", null, count);

    private static DashboardStatistics.Filter Filter(DateTime from, DateTime through, string? client,
        DashboardStatistics.Dimension[] groupBy) => new(from, through, client, null, null, null, null, groupBy);
}
