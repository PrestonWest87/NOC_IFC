using Microsoft.Data.Sqlite;
using System.Text.RegularExpressions;

namespace NocIfc.Infrastructure.Persistence.EntityFramework;

// Normalized description of an SQLite schema: tables, columns (type, nullability, default, key),
// indexes (columns, uniqueness, origin), foreign keys, and AUTOINCREMENT. Object names that do not
// change behavior (constraint/autoindex names, column order, DDL whitespace) are excluded, so a
// database created by EF migrations and one created by Alembic compare equal when they behave alike.
public static class SchemaSnapshot
{
    private static readonly Regex ColumnLinePattern = new(
        @"^column (?<key>\S+) type=(?<type>\S+) notnull=(?<notnull>\d+) default=(?<default>.*) pk=(?<pk>\d+)$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly HashSet<string> IgnoredTables = new(StringComparer.Ordinal)
    {
        "alembic_version", "__EFMigrationsHistory", "__EFMigrationsLock",
        "jms_crime_incidents", // Retired Python-only table; preserve its data but keep it outside the EF model.
    };
    private const string CrimeDispatchedColumn =
        "column crime_incidents.is_alert_dispatched type=BOOLEAN notnull=0 default=null pk=0";
    private const string CrimeDispatchedIndex = "index crime_incidents(is_alert_dispatched) unique=0 origin=c";
    // Older Alembic databases may retain these non-unique lookup indexes; keep them but ignore them for baseline comparison.
    private static readonly HashSet<string> CompatibleLegacyIndexes = new(StringComparer.Ordinal)
    {
        "index node_aliases(is_verified) unique=0 origin=c",
        "index node_aliases(mapped_location_name) unique=0 origin=c",
    };
    // Exact server defaults added to pre-existing tables by Alembic revision 20261002_0001.
    private static readonly IReadOnlyDictionary<string, string> LegacyAddedDefaults = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["users.account_type"] = "'individual'",
        ["users.is_active"] = "TRUE",
        ["users.theme"] = "'standard'",
        ["users.default_shift"] = "'No Shift'",
        ["registration_invites.email"] = "''",
        ["registration_invites.email_normalized"] = "''",
        ["registration_invites.account_type"] = "'individual'",
        ["articles.enrichment_status"] = "'enriched'",
        ["articles.enrichment_attempts"] = "0",
        ["system_config.permission_catalog_version"] = "0",
        ["system_config.scheduler_revision"] = "0",
        ["system_config.scheduler_applied_revision"] = "0",
        ["system_config.alerted_eq_ids"] = "'[]'",
        ["system_config.alerted_wildfire_ids"] = "'[]'",
        ["system_config.wildfire_proximity_state"] = "'{}'",
        ["system_config.baseline_override_cyber"] = "0.0",
        ["system_config.baseline_override_phys"] = "0.0",
        ["system_config.public_app_url"] = "'http://localhost:8501'",
        ["system_config.failed_login_alert_enabled"] = "FALSE",
        ["system_config.failed_login_alert_recipients"] = "''",
        ["system_config.failed_login_alert_threshold"] = "5",
        ["system_config.failed_login_alert_window_minutes"] = "5",
        ["system_config.sys_countermeasures"] = "3",
        ["system_config.net_countermeasures"] = "3",
        ["system_config.scoring_mode"] = "'auto'",
        ["system_config.cyber_criticality_override"] = "0",
        ["system_config.cyber_lethality_override"] = "0",
        ["system_config.physical_criticality_override"] = "0",
        ["system_config.physical_lethality_override"] = "0",
        ["system_config.internal_criticality_override"] = "0",
        ["system_config.internal_lethality_override"] = "0",
        ["system_config.global_risk_offset"] = "0",
        ["system_config.internal_risk_offset"] = "0",
        ["system_config.llm_context_window"] = "128000",
        ["solarwinds_alerts.is_dispatched"] = "FALSE",
        ["solarwinds_alerts.is_ticketed"] = "FALSE",
        ["monitored_locations.district"] = "'Central'",
        ["monitored_locations.under_maintenance"] = "FALSE",
        ["shift_logs.author_role"] = "'analyst'",
        ["shift_logs.is_deleted"] = "FALSE",
        ["crime_incidents.is_alert_dispatched"] = "FALSE",
    };

    public static IReadOnlyList<string> Read(SqliteConnection connection) => Read(connection, null);

    public static IReadOnlyList<string> Read(SqliteConnection connection, SqliteTransaction? transaction)
    {
        var lines = new List<string>();
        foreach (var (table, sql) in Rows(connection,
                     "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                     r => (r.GetString(0), r.GetString(1)), transaction))
        {
            if (IgnoredTables.Contains(table))
            {
                continue;
            }

            lines.Add($"table {table}");
            if (sql.Contains("AUTOINCREMENT", StringComparison.OrdinalIgnoreCase))
            {
                lines.Add($"autoincrement {table}");
            }

            lines.AddRange(Rows(connection, $"SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info('{table}')",
                r => $"column {table}.{r.GetString(0)} type={r.GetString(1).ToUpperInvariant()} notnull={r.GetInt64(2)}"
                     + $" default={NormalizeDefault(r.IsDBNull(3) ? null : r.GetString(3))} pk={r.GetInt64(4)}", transaction));

            foreach (var (index, unique, origin) in Rows(connection, $"SELECT name, \"unique\", origin FROM pragma_index_list('{table}')",
                         r => (r.GetString(0), r.GetInt64(1), r.GetString(2)), transaction))
            {
                var columns = string.Join(",", Rows(connection,
                    $"SELECT name FROM pragma_index_info('{index.Replace("'", "''")}') ORDER BY seqno", r => r.GetString(0), transaction));
                lines.Add($"index {table}({columns}) unique={unique} origin={origin}");
            }

            lines.AddRange(Rows(connection, $"SELECT id, \"from\", \"table\", \"to\", on_update, on_delete FROM pragma_foreign_key_list('{table}') ORDER BY id, seq",
                    r => (Id: r.GetInt64(0), From: r.GetString(1), Table: r.GetString(2), To: r.IsDBNull(3) ? "" : r.GetString(3),
                          OnUpdate: r.GetString(4), OnDelete: r.GetString(5)), transaction)
                .GroupBy(fk => fk.Id)
                .Select(fk => $"fk {table}({string.Join(",", fk.Select(c => c.From))}) -> {fk.First().Table}"
                              + $"({string.Join(",", fk.Select(c => c.To))}) on_update={fk.First().OnUpdate} on_delete={fk.First().OnDelete}"));
        }

        lines.Sort(StringComparer.Ordinal);
        return lines;
    }

    public static IReadOnlyList<string> Read(string databasePath)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = databasePath, Mode = SqliteOpenMode.ReadOnly, Pooling = false,
        }.ToString());
        connection.Open();
        return Read(connection);
    }

    // Embedded snapshot of the Alembic 20261125_0025 schema the EF baseline migration reproduces.
    public static IReadOnlyList<string> AlembicBaseline()
    {
        using var stream = typeof(SchemaSnapshot).Assembly
            .GetManifestResourceStream("NocIfc.Infrastructure.alembic_20261125_0025.schema")
            ?? throw new InvalidOperationException("Embedded Alembic baseline schema snapshot is missing.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries);
    }

    public static string Diff(IReadOnlyList<string> expected, IReadOnlyList<string> actual) =>
        string.Join("\n", expected.Except(actual).Select(l => "- " + l).Concat(actual.Except(expected).Select(l => "+ " + l)));

    public static bool IsCompatibleLegacyAlembicShape(
        IReadOnlyList<string> expected,
        IReadOnlyList<string> actual)
    {
        var expectedColumns = expected.Where(line => line.StartsWith("column ", StringComparison.Ordinal))
            .Select(line => (Match: ColumnLinePattern.Match(line), Line: line))
            .Where(item => item.Match.Success)
            .ToDictionary(item => item.Match.Groups["key"].Value, item => item.Line, StringComparer.Ordinal);
        var expectedSet = expected.ToHashSet(StringComparer.Ordinal);
        var hasCrimeDispatched = actual.Any(line => line.StartsWith(
            "column crime_incidents.is_alert_dispatched ", StringComparison.Ordinal));
        var missingCrimeDispatched = expectedSet.Contains(CrimeDispatchedColumn) && !hasCrimeDispatched;
        if (missingCrimeDispatched && !actual.Contains("table crime_incidents", StringComparer.Ordinal)) return false;
        var comparableExpected = missingCrimeDispatched
            ? expected.Where(line => line != CrimeDispatchedColumn && line != CrimeDispatchedIndex)
            : expected;
        var normalized = new List<string>();
        foreach (var line in actual)
        {
            if (CompatibleLegacyIndexes.Contains(line) && !expectedSet.Contains(line)) continue;
            if (line == "index node_aliases(node_pattern) unique=1 origin=c"
                && expectedSet.Contains("index node_aliases(node_pattern) unique=0 origin=c"))
            {
                normalized.Add("index node_aliases(node_pattern) unique=0 origin=c");
                continue;
            }
            normalized.Add(NormalizeLegacyColumn(line, expectedColumns));
        }
        normalized.Sort(StringComparer.Ordinal);
        return comparableExpected.Order(StringComparer.Ordinal).SequenceEqual(normalized, StringComparer.Ordinal);
    }

    private static string NormalizeLegacyColumn(
        string line,
        IReadOnlyDictionary<string, string> expectedColumns)
    {
        var actual = ColumnLinePattern.Match(line);
        if (!actual.Success || !expectedColumns.TryGetValue(actual.Groups["key"].Value, out var expectedLine)) return line;
        var baseline = ColumnLinePattern.Match(expectedLine);
        if (!baseline.Success) return line;

        var key = actual.Groups["key"].Value;
        var type = actual.Groups["type"].Value;
        var nullability = actual.Groups["notnull"].Value;
        var defaultValue = actual.Groups["default"].Value;
        if (type == "TIMESTAMP" && baseline.Groups["type"].Value == "DATETIME")
        {
            type = "DATETIME";
        }
        if (key == "monitored_locations.priority" && type == "INTEGER" && baseline.Groups["type"].Value == "VARCHAR")
        {
            type = "VARCHAR";
        }
        if (key == "users.created_at" && nullability == "0" && baseline.Groups["notnull"].Value == "1")
        {
            nullability = "1";
        }
        if (baseline.Groups["default"].Value == "null"
            && LegacyAddedDefaults.TryGetValue(key, out var legacyDefault)
            && LegacyDefaultsMatch(defaultValue, legacyDefault))
        {
            defaultValue = "null";
        }
        return $"column {key} type={type} notnull={nullability} default={defaultValue} pk={actual.Groups["pk"].Value}";
    }

    private static bool LegacyDefaultsMatch(string actual, string expected) =>
        actual == expected
        || expected == "FALSE" && actual == "0"
        || expected == "TRUE" && actual == "1";

    // `DEFAULT 0` and EF's `DEFAULT (0)` are the same default.
    private static string NormalizeDefault(string? value)
    {
        if (value is null)
        {
            return "null";
        }
        var text = value.Trim();
        while (text.Length > 1 && text[0] == '(' && text[^1] == ')')
        {
            text = text[1..^1].Trim();
        }
        return text;
    }

    private static List<T> Rows<T>(
        SqliteConnection connection,
        string sql,
        Func<SqliteDataReader, T> map,
        SqliteTransaction? transaction = null)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        using var reader = command.ExecuteReader();
        var rows = new List<T>();
        while (reader.Read())
        {
            rows.Add(map(reader));
        }
        return rows;
    }
}
