using System.Globalization;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Domain.Reporting;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteChangeRequestStore(SqliteConnectionFactory connections) : IChangeRequestStore
{
    public async Task ReplaceAsync(IReadOnlyList<ChangeRequest> changes, DateTime importedAtUtc, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction();
        await using (var clear = connection.CreateCommand())
        {
            clear.Transaction = transaction;
            clear.CommandText = "DELETE FROM infrastructure_change_requests";
            await clear.ExecuteNonQueryAsync(cancellationToken);
        }
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO infrastructure_change_requests (display_id, summary, status, risk_level, start_at, end_at, imported_at)
            VALUES ($display_id, $summary, $status, $risk_level, $start_at, $end_at, $imported_at)
            """;
        var displayId = insert.Parameters.Add("$display_id", Microsoft.Data.Sqlite.SqliteType.Text);
        var summary = insert.Parameters.Add("$summary", Microsoft.Data.Sqlite.SqliteType.Text);
        var status = insert.Parameters.Add("$status", Microsoft.Data.Sqlite.SqliteType.Text);
        var riskLevel = insert.Parameters.Add("$risk_level", Microsoft.Data.Sqlite.SqliteType.Integer);
        var startAt = insert.Parameters.Add("$start_at", Microsoft.Data.Sqlite.SqliteType.Text);
        var endAt = insert.Parameters.Add("$end_at", Microsoft.Data.Sqlite.SqliteType.Text);
        insert.Parameters.AddWithValue("$imported_at", FormatDate(importedAtUtc));
        foreach (var change in changes)
        {
            displayId.Value = change.DisplayId;
            summary.Value = change.Summary;
            status.Value = change.Status;
            riskLevel.Value = change.RiskLevel;
            startAt.Value = change.StartUtc is { } start ? FormatDate(start) : DBNull.Value;
            endAt.Value = change.EndUtc is { } end ? FormatDate(end) : DBNull.Value;
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        await transaction.CommitAsync(cancellationToken);
    }

    public async Task<(IReadOnlyList<ChangeRequest> Changes, DateTime? ImportedAtUtc)> GetAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT display_id, summary, status, risk_level, start_at, end_at, imported_at FROM infrastructure_change_requests ORDER BY id";
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var changes = new List<ChangeRequest>();
        DateTime? importedAt = null;
        while (await reader.ReadAsync(cancellationToken))
        {
            changes.Add(new ChangeRequest(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetInt32(3), ReadDate(reader, 4), ReadDate(reader, 5)));
            importedAt ??= DateTime.SpecifyKind(reader.GetDateTime(6), DateTimeKind.Utc);
        }
        return (changes, importedAt);
    }

    private static DateTime? ReadDate(Microsoft.Data.Sqlite.SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : DateTime.SpecifyKind(reader.GetDateTime(ordinal), DateTimeKind.Utc);

    private static string FormatDate(DateTime value) => value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
}
