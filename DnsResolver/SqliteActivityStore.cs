using Microsoft.Data.Sqlite;

internal sealed class SqliteActivityStore : IDisposable
{
    internal sealed record Delta(DateTime HourUtc, string Client, string Domain, ushort Type,
        string Decision, string Source, string? BlockSource, long Count);

    private const int SchemaVersion = 3;
    private const int VacuumPagesPerSweep = 256;
    private const int HoursInDay = 24;
    private readonly string writeConnectionString;
    private readonly string readConnectionString;
    private readonly SqliteConnection writer;

    public SqliteActivityStore(string directory)
    {
        Directory.CreateDirectory(directory);
        string databasePath = Path.Combine(directory, "activity.db");
        writeConnectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = true,
            DefaultTimeout = 5
        }.ToString();
        readConnectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = true,
            DefaultTimeout = 5
        }.ToString();
        writer = new SqliteConnection(writeConnectionString);
        writer.Open();
        Initialize();
        RemoveLegacySnapshots(directory);
    }

    public void Write(Guid batchId, IEnumerable<Delta> deltas)
    {
        using SqliteTransaction transaction = writer.BeginTransaction();
        using (var prune = writer.CreateCommand())
        {
            prune.Transaction = transaction;
            prune.CommandText = "DELETE FROM WriteBatches WHERE Id <> $id;";
            prune.Parameters.AddWithValue("$id", batchId.ToString("N"));
            prune.ExecuteNonQuery();
        }
        using var marker = writer.CreateCommand();
        marker.Transaction = transaction;
        // Keep the same ID when retrying a batch so a committed write cannot be counted twice.
        marker.CommandText = "INSERT OR IGNORE INTO WriteBatches (Id) VALUES ($id);";
        marker.Parameters.AddWithValue("$id", batchId.ToString("N"));
        int inserted = marker.ExecuteNonQuery();
        if (inserted == 0)
        {
            transaction.Commit();
            return;
        }

        using var upsert = writer.CreateCommand();
        upsert.Transaction = transaction;
        upsert.CommandText = """
            INSERT INTO QueryCounts (HourUtc, Client, Domain, RecordType, Decision, Source, QueryCount)
            VALUES ($hour, $client, $domain, $type, $decision, $source, $count)
            ON CONFLICT (HourUtc, Client, Domain, RecordType, Decision, Source)
            DO UPDATE SET QueryCount = QueryCount + excluded.QueryCount;
            """;
        var hourParameter = upsert.Parameters.Add("$hour", SqliteType.Integer);
        var clientParameter = upsert.Parameters.Add("$client", SqliteType.Text);
        var domainParameter = upsert.Parameters.Add("$domain", SqliteType.Text);
        var typeParameter = upsert.Parameters.Add("$type", SqliteType.Integer);
        var decisionParameter = upsert.Parameters.Add("$decision", SqliteType.Text);
        var sourceParameter = upsert.Parameters.Add("$source", SqliteType.Text);
        var countParameter = upsert.Parameters.Add("$count", SqliteType.Integer);
        upsert.Prepare();

        var attribution = new Dictionary<(long Hour, string Source, string Client, string Domain), long>();
        foreach (Delta delta in deltas)
        {
            hourParameter.Value = ToHour(delta.HourUtc);
            clientParameter.Value = delta.Client;
            domainParameter.Value = delta.Domain;
            typeParameter.Value = delta.Type;
            decisionParameter.Value = delta.Decision;
            sourceParameter.Value = delta.Source;
            countParameter.Value = delta.Count;
            upsert.ExecuteNonQuery();
            if (delta.Decision.StartsWith("Blocked", StringComparison.Ordinal))
            {
                var key = (ToHour(delta.HourUtc), delta.BlockSource ?? "Unattributed", delta.Client, delta.Domain);
                attribution.TryGetValue(key, out long count);
                attribution[key] = count + delta.Count;
            }
        }

        using var blockCounts = writer.CreateCommand();
        blockCounts.Transaction = transaction;
        blockCounts.CommandText = """
            INSERT INTO BlockAttribution (HourUtc, Source, Client, Domain, QueryCount)
            VALUES ($hour, $source, $client, $domain, $count)
            ON CONFLICT (HourUtc, Source, Client, Domain) DO UPDATE SET QueryCount = QueryCount + excluded.QueryCount;
            """;
        var blockHour = blockCounts.Parameters.Add("$hour", SqliteType.Integer);
        var blockSource = blockCounts.Parameters.Add("$source", SqliteType.Text);
        var blockCount = blockCounts.Parameters.Add("$count", SqliteType.Integer);
        var blockClient = blockCounts.Parameters.Add("$client", SqliteType.Text);
        var blockDomain = blockCounts.Parameters.Add("$domain", SqliteType.Text);
        blockCounts.Prepare();
        foreach (var ((hour, source, client, domain), count) in attribution)
        {
            blockClient.Value = client;
            blockDomain.Value = domain;
            blockHour.Value = hour;
            blockSource.Value = source;
            blockCount.Value = count;
            blockCounts.ExecuteNonQuery();
        }

        transaction.Commit();
    }

    public DashboardStatistics.Activity Last24Hours()
    {
        DateTime now = DateTime.UtcNow;
        DateTime end = new(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc);
        DateTime start = end.AddHours(-(HoursInDay - 1));
        long startHour = ToHour(start);
        long endHour = ToHour(end);
        using var connection = new SqliteConnection(readConnectionString);
        connection.Open();

        long total;
        long blocked;
        int activeClients;
        using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT COALESCE(SUM(QueryCount), 0),
                       COALESCE(SUM(CASE WHEN Decision LIKE 'Blocked%' THEN QueryCount ELSE 0 END), 0),
                       COUNT(DISTINCT Client)
                FROM QueryCounts WHERE HourUtc BETWEEN $start AND $end;
                """;
            AddRange(command, startHour, endHour);
            using SqliteDataReader reader = command.ExecuteReader();
            reader.Read();
            total = reader.GetInt64(0);
            blocked = reader.GetInt64(1);
            activeClients = reader.GetInt32(2);
        }

        DashboardStatistics.Count[] clients = ReadCounts(connection, "Client", startHour, endHour, false);
        DashboardStatistics.Count[] domains = ReadCounts(connection, "Domain", startHour, endHour, false);
        DashboardStatistics.Count[] blockedDomains = ReadCounts(connection, "Domain", startHour, endHour, true);
        DashboardStatistics.Count[] types = ReadCounts(connection, "RecordType", startHour, endHour, false);
        DashboardStatistics.Count[] sources = ReadCounts(connection, "Source", startHour, endHour, false);
        var hourCounts = ReadHours(connection, startHour, endHour);
        var timeline = new (string Label, long Value, long Blocked)[HoursInDay];
        for (int index = 0; index < timeline.Length; index++)
        {
            DateTime hour = start.AddHours(index);
            long key = ToHour(hour);
            bool found = hourCounts.TryGetValue(key, out (long Value, long Blocked) value);
            timeline[index] = (hour.ToLocalTime().ToString("htt", System.Globalization.CultureInfo.InvariantCulture),
                found ? value.Value : 0, found ? value.Blocked : 0);
        }

        DashboardStatistics.Count[] attribution = ReadBlockAttribution(connection, startHour, endHour, blocked, null);
        return new DashboardStatistics.Activity(total, blocked, activeClients, timeline,
            clients.Take(10).ToArray(), domains.Take(10).ToArray(), blockedDomains, types, sources, attribution);
    }

    public DashboardStatistics.BlockedPair[] BlockedPairs(string? domain, string? source,
        out DashboardStatistics.Count[] sources)
    {
        DateTime now = DateTime.UtcNow;
        DateTime end = new(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc);
        using var connection = new SqliteConnection(readConnectionString);
        connection.Open();
        using var command = connection.CreateCommand();
        using var snapshot = connection.BeginTransaction(deferred: true);
        command.Transaction = snapshot;
        command.CommandText = "SELECT Client, Domain, SUM(QueryCount) FROM " +
            (source is null ? "QueryCounts WHERE Decision LIKE 'Blocked%'" :
                "BlockAttribution WHERE Source = $source AND Client <> ''") +
            " AND HourUtc BETWEEN $start AND $end" +
            (domain is null ? "" : " AND Domain = $domain") + " GROUP BY Client, Domain;";
        if (source is not null)
            command.Parameters.AddWithValue("$source", source);
        AddRange(command, ToHour(end.AddHours(-(HoursInDay - 1))), ToHour(end));
        if (domain is not null)
            command.Parameters.AddWithValue("$domain", domain);
        var result = new List<DashboardStatistics.BlockedPair>();
        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
            result.Add(new DashboardStatistics.BlockedPair(reader.GetString(0), reader.GetString(1), reader.GetInt64(2)));
        reader.Close();
        sources = domain is null && source is null
            ? ReadBlockAttribution(connection, ToHour(end.AddHours(-(HoursInDay - 1))), ToHour(end),
                result.Sum(static pair => pair.Count), snapshot) : [];
        return result.ToArray();
    }

    public DashboardStatistics.Breakdown Query(DashboardStatistics.Filter filter)
    {
        if (filter.GroupBy is null || filter.GroupBy.Length == 0 ||
            filter.GroupBy.Distinct().Count() != filter.GroupBy.Length)
            throw new ArgumentException("Choose one or more different fields to group by.", nameof(filter));
        if (filter.FromUtc.Kind != DateTimeKind.Utc || filter.ThroughUtc.Kind != DateTimeKind.Utc ||
            filter.FromUtc > filter.ThroughUtc)
            throw new ArgumentException("Use a valid UTC time range.", nameof(filter));

        // SQL column names are selected from this fixed enum mapping; filter values remain parameters.
        string[] columns = filter.GroupBy.Select(DimensionColumn).ToArray();
        var conditions = new List<string> { "HourUtc BETWEEN $start AND $end" };
        using var connection = new SqliteConnection(readConnectionString);
        connection.Open();
        using var command = connection.CreateCommand();
        command.Parameters.AddWithValue("$start", ToHour(HourStart(filter.FromUtc)));
        command.Parameters.AddWithValue("$end", ToHour(HourStart(filter.ThroughUtc)));
        AddFilter(conditions, command, "Client", "$client", filter.Client);
        AddFilter(conditions, command, "Domain", "$domain", filter.Domain);
        if (filter.RecordType is ushort type)
        {
            conditions.Add("RecordType = $type");
            command.Parameters.AddWithValue("$type", type);
        }
        AddFilter(conditions, command, "Decision", "$decision", filter.Decision);
        AddFilter(conditions, command, "Source", "$source", filter.Source);
        string groupedColumns = string.Join(", ", columns);
        command.CommandText = $"""
            SELECT {groupedColumns}, SUM(QueryCount),
                   SUM(CASE WHEN Decision LIKE 'Blocked%' THEN QueryCount ELSE 0 END)
            FROM QueryCounts WHERE {string.Join(" AND ", conditions)}
            GROUP BY {groupedColumns} ORDER BY SUM(QueryCount) DESC;
            """;

        var groups = new List<DashboardStatistics.Group>();
        long queries = 0;
        long blocked = 0;
        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            var values = new string[columns.Length];
            for (int index = 0; index < columns.Length; index++)
            {
                values[index] = filter.GroupBy[index] switch
                {
                    DashboardStatistics.Dimension.RecordType => TypeName((ushort)reader.GetInt32(index)),
                    DashboardStatistics.Dimension.Hour => DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(index))
                        .ToLocalTime().ToString("yyyy-MM-dd HH:mm zzz", System.Globalization.CultureInfo.InvariantCulture),
                    _ => reader.GetString(index)
                };
            }
            long count = reader.GetInt64(columns.Length);
            long blockedCount = reader.GetInt64(columns.Length + 1);
            groups.Add(new DashboardStatistics.Group(values, count, blockedCount));
            queries += count;
            blocked += blockedCount;
        }
        return new DashboardStatistics.Breakdown(queries, blocked, groups.ToArray());
    }

    public void Maintain(DateTime cutoff)
    {
        using (var command = writer.CreateCommand())
        {
            command.CommandText = "DELETE FROM QueryCounts WHERE HourUtc < $cutoff; DELETE FROM BlockAttribution WHERE HourUtc < $cutoff;";
            command.Parameters.AddWithValue("$cutoff", ToHour(cutoff));
            command.ExecuteNonQuery();
        }

        using (var command = writer.CreateCommand())
        {
            command.CommandText = $"PRAGMA incremental_vacuum({VacuumPagesPerSweep}); PRAGMA wal_checkpoint(PASSIVE);";
            command.ExecuteNonQuery();
        }
    }

    private void Initialize()
    {
        Execute(writer, "PRAGMA auto_vacuum=INCREMENTAL;");
        using (var command = writer.CreateCommand())
        {
            command.CommandText = "PRAGMA journal_mode=WAL;";
            command.ExecuteScalar();
        }
        Execute(writer, "PRAGMA synchronous=FULL;");

        int version;
        using (var command = writer.CreateCommand())
        {
            command.CommandText = "PRAGMA user_version;";
            version = Convert.ToInt32(command.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
        }
        if (version > SchemaVersion)
            throw new InvalidDataException($"The statistics database schema version {version} is newer than this application supports.");
        if (version == 0)
        {
            using SqliteTransaction transaction = writer.BeginTransaction();
            using var command = writer.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                CREATE TABLE QueryCounts (
                    HourUtc INTEGER NOT NULL,
                    Client TEXT NOT NULL,
                    Domain TEXT NOT NULL,
                    RecordType INTEGER NOT NULL,
                    Decision TEXT NOT NULL,
                    Source TEXT NOT NULL,
                    QueryCount INTEGER NOT NULL,
                    PRIMARY KEY (HourUtc, Client, Domain, RecordType, Decision, Source)
                ) WITHOUT ROWID;
                CREATE INDEX IX_QueryCounts_Client_Time ON QueryCounts (Client, HourUtc);
                CREATE INDEX IX_QueryCounts_Domain_Time ON QueryCounts (Domain, HourUtc);
                CREATE TABLE WriteBatches (Id TEXT NOT NULL PRIMARY KEY) WITHOUT ROWID;
                PRAGMA user_version=1;
                """;
            command.ExecuteNonQuery();
            transaction.Commit();
            version = 1;
        }
        if (version == 1)
        {
            using SqliteTransaction transaction = writer.BeginTransaction();
            using var command = writer.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                CREATE TABLE BlockAttribution (
                    HourUtc INTEGER NOT NULL,
                    Source TEXT NOT NULL,
                    QueryCount INTEGER NOT NULL,
                    PRIMARY KEY (HourUtc, Source)
                ) WITHOUT ROWID;
                PRAGMA user_version=2;
                """;
            command.ExecuteNonQuery();
            transaction.Commit();
        }
        if (version < 3)
        {
            // Older hourly totals have no client or domain. Keep them only in the source summary.
            using var transaction = writer.BeginTransaction();
            using var upgrade = writer.CreateCommand();
            upgrade.Transaction = transaction;
            upgrade.CommandText = """
                ALTER TABLE BlockAttribution RENAME TO HourlyBlocks;
                CREATE TABLE BlockAttribution (
                    HourUtc INTEGER NOT NULL, Source TEXT NOT NULL, Client TEXT NOT NULL,
                    Domain TEXT NOT NULL, QueryCount INTEGER NOT NULL,
                    PRIMARY KEY (HourUtc, Source, Client, Domain)
                ) WITHOUT ROWID;
                INSERT INTO BlockAttribution SELECT HourUtc, Source, '', '', QueryCount FROM HourlyBlocks;
                DROP TABLE HourlyBlocks;
                PRAGMA user_version=3;
                """;
            upgrade.ExecuteNonQuery();
            transaction.Commit();
        }
        Execute(writer, "DELETE FROM WriteBatches;");
    }

    private static DashboardStatistics.Count[] ReadBlockAttribution(SqliteConnection connection,
        long startHour, long endHour, long blocked, SqliteTransaction? transaction)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT Source, SUM(QueryCount) FROM BlockAttribution
            WHERE HourUtc BETWEEN $start AND $end GROUP BY Source ORDER BY SUM(QueryCount) DESC, Source;
            """;
        AddRange(command, startHour, endHour);
        var counts = new List<DashboardStatistics.Count>();
        long attributed = 0;
        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            long count = reader.GetInt64(1);
            counts.Add(new DashboardStatistics.Count(reader.GetString(0), count));
            attributed += count;
        }
        if (blocked > attributed)
        {
            int index = counts.FindIndex(static item => item.Name == "Unattributed");
            if (index < 0)
                counts.Add(new DashboardStatistics.Count("Unattributed", blocked - attributed));
            else
                counts[index] = new("Unattributed", counts[index].Value + blocked - attributed);
        }
        return counts.OrderByDescending(static item => item.Value).ToArray();
    }

    private static DashboardStatistics.Count[] ReadCounts(SqliteConnection connection, string column,
        long startHour, long endHour, bool blockedOnly)
    {
        if (column is not ("Client" or "Domain" or "RecordType" or "Source"))
            throw new ArgumentException("Unsupported statistics grouping field.", nameof(column));
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {column}, SUM(QueryCount) FROM QueryCounts WHERE HourUtc BETWEEN $start AND $end" +
            (blockedOnly ? " AND Decision LIKE 'Blocked%'" : "") +
            $" GROUP BY {column} ORDER BY SUM(QueryCount) DESC, {column}" + (blockedOnly ? " LIMIT 10;" : ";");
        AddRange(command, startHour, endHour);
        using SqliteDataReader reader = command.ExecuteReader();
        var result = new List<DashboardStatistics.Count>();
        while (reader.Read())
        {
            string name = column == "RecordType" ? TypeName((ushort)reader.GetInt32(0)) : reader.GetString(0);
            result.Add(new DashboardStatistics.Count(name, reader.GetInt64(1)));
        }
        return result.ToArray();
    }

    private static Dictionary<long, (long Value, long Blocked)> ReadHours(SqliteConnection connection,
        long startHour, long endHour)
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT HourUtc, SUM(QueryCount),
                   SUM(CASE WHEN Decision LIKE 'Blocked%' THEN QueryCount ELSE 0 END)
            FROM QueryCounts WHERE HourUtc BETWEEN $start AND $end GROUP BY HourUtc;
            """;
        AddRange(command, startHour, endHour);
        using SqliteDataReader reader = command.ExecuteReader();
        var result = new Dictionary<long, (long Value, long Blocked)>();
        while (reader.Read())
            result.Add(reader.GetInt64(0), (reader.GetInt64(1), reader.GetInt64(2)));
        return result;
    }

    private static void AddRange(SqliteCommand command, long startHour, long endHour)
    {
        command.Parameters.AddWithValue("$start", startHour);
        command.Parameters.AddWithValue("$end", endHour);
    }

    private static void AddFilter(List<string> conditions, SqliteCommand command, string column,
        string parameter, string? value)
    {
        if (value is null)
            return;
        conditions.Add($"{column} = {parameter}");
        command.Parameters.AddWithValue(parameter, value);
    }

    private static string DimensionColumn(DashboardStatistics.Dimension dimension) => dimension switch
    {
        DashboardStatistics.Dimension.Hour => "HourUtc",
        DashboardStatistics.Dimension.Client => "Client",
        DashboardStatistics.Dimension.Domain => "Domain",
        DashboardStatistics.Dimension.RecordType => "RecordType",
        DashboardStatistics.Dimension.Decision => "Decision",
        DashboardStatistics.Dimension.Source => "Source",
        _ => throw new ArgumentOutOfRangeException(nameof(dimension))
    };

    private static DateTime HourStart(DateTime value) => new(value.Year, value.Month, value.Day,
        value.Hour, 0, 0, DateTimeKind.Utc);

    private static long ToHour(DateTime value) => new DateTimeOffset(value, TimeSpan.Zero).ToUnixTimeSeconds();

    private static void Execute(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static string TypeName(ushort type) => type switch
    {
        1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT",
        28 => "AAAA", 33 => "SRV", 64 => "SVCB", 65 => "HTTPS", 255 => "ANY", 0 => "Unknown",
        _ => "TYPE" + type.ToString(System.Globalization.CultureInfo.InvariantCulture)
    };

    private static void RemoveLegacySnapshots(string directory)
    {
        foreach (string file in Directory.EnumerateFiles(directory, "????-??-??.json"))
        {
            string name = Path.GetFileNameWithoutExtension(file);
            if (DateTime.TryParseExact(name, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out _))
                File.Delete(file);
        }
        foreach (string file in Directory.EnumerateFiles(directory, "*.tmp"))
            File.Delete(file);
    }

    public void Dispose() => writer.Dispose();
}
