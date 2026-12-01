using Microsoft.Data.Sqlite;

namespace NocIfc.Infrastructure.Persistence.EntityFramework;

// Normalized description of an SQLite schema: tables, columns (type, nullability, default, key),
// indexes (columns, uniqueness, origin), foreign keys, and AUTOINCREMENT. Object names that do not
// change behavior (constraint/autoindex names, column order, DDL whitespace) are excluded, so a
// database created by EF migrations and one created by Alembic compare equal when they behave alike.
public static class SchemaSnapshot
{
    private static readonly HashSet<string> IgnoredTables = new(StringComparer.Ordinal)
    {
        "alembic_version", "__EFMigrationsHistory", "__EFMigrationsLock",
    };

    public static IReadOnlyList<string> Read(SqliteConnection connection)
    {
        var lines = new List<string>();
        foreach (var (table, sql) in Rows(connection,
                     "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                     r => (r.GetString(0), r.GetString(1))))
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
                     + $" default={NormalizeDefault(r.IsDBNull(3) ? null : r.GetString(3))} pk={r.GetInt64(4)}"));

            foreach (var (index, unique, origin) in Rows(connection, $"SELECT name, \"unique\", origin FROM pragma_index_list('{table}')",
                         r => (r.GetString(0), r.GetInt64(1), r.GetString(2))))
            {
                var columns = string.Join(",", Rows(connection,
                    $"SELECT name FROM pragma_index_info('{index.Replace("'", "''")}') ORDER BY seqno", r => r.GetString(0)));
                lines.Add($"index {table}({columns}) unique={unique} origin={origin}");
            }

            lines.AddRange(Rows(connection, $"SELECT id, \"from\", \"table\", \"to\", on_update, on_delete FROM pragma_foreign_key_list('{table}') ORDER BY id, seq",
                    r => (Id: r.GetInt64(0), From: r.GetString(1), Table: r.GetString(2), To: r.IsDBNull(3) ? "" : r.GetString(3),
                          OnUpdate: r.GetString(4), OnDelete: r.GetString(5)))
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

    private static List<T> Rows<T>(SqliteConnection connection, string sql, Func<SqliteDataReader, T> map)
    {
        using var command = connection.CreateCommand();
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
