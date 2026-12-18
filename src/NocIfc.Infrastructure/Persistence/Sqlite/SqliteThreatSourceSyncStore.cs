using System.Globalization;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;
using NocIfc.Infrastructure.Persistence.EntityFramework;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteThreatSourceSyncStore(SqliteConnectionFactory connections) : IThreatSourceSyncStore
{
    private const string Columns = "source_key, source_kind, last_attempt_at, last_success_at, last_failure_kind, "
        + "last_http_status, last_duration_ms, items_seen, items_added";

    public async Task<ThreatSourceSyncState?> GetAsync(string sourceKey, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Columns} FROM threat_source_sync_state WHERE source_key = $sourceKey";
        command.Parameters.AddWithValue("$sourceKey", sourceKey);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? Read(reader) : null;
    }

    public async Task<IReadOnlyList<ThreatSourceSyncState>> GetAllAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Columns} FROM threat_source_sync_state ORDER BY source_key";
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var states = new List<ThreatSourceSyncState>();
        while (await reader.ReadAsync(cancellationToken)) states.Add(Read(reader));
        return states;
    }

    public async Task UpsertAsync(ThreatSourceSyncState state, CancellationToken cancellationToken)
    {
        Validate(state);
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO threat_source_sync_state(
                source_key, source_kind, last_attempt_at, last_success_at, last_failure_kind,
                last_http_status, last_duration_ms, items_seen, items_added)
            VALUES (
                $sourceKey, $sourceKind, $lastAttemptAt, $lastSuccessAt, $lastFailureKind,
                $lastHttpStatus, $lastDurationMs, $itemsSeen, $itemsAdded)
            ON CONFLICT(source_key) DO UPDATE SET
                source_kind = excluded.source_kind,
                last_attempt_at = excluded.last_attempt_at,
                last_success_at = excluded.last_success_at,
                last_failure_kind = excluded.last_failure_kind,
                last_http_status = excluded.last_http_status,
                last_duration_ms = excluded.last_duration_ms,
                items_seen = excluded.items_seen,
                items_added = excluded.items_added
            """;
        command.Parameters.AddWithValue("$sourceKey", state.SourceKey);
        command.Parameters.AddWithValue("$sourceKind", state.SourceKind);
        command.Parameters.AddWithValue("$lastAttemptAt", FormatDate(state.LastAttemptAt));
        AddNullableDate(command, "$lastSuccessAt", state.LastSuccessAt);
        AddNullable(command, "$lastFailureKind", state.LastFailureKind);
        AddNullable(command, "$lastHttpStatus", state.LastHttpStatus);
        AddNullable(command, "$lastDurationMs", state.LastDurationMs);
        AddNullable(command, "$itemsSeen", state.ItemsSeen);
        AddNullable(command, "$itemsAdded", state.ItemsAdded);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static void Validate(ThreatSourceSyncState state)
    {
        if (string.IsNullOrWhiteSpace(state.SourceKey) || state.SourceKey.Length > 128)
            throw new ArgumentException("source_key must contain 1 to 128 characters.", nameof(state));
        if (state.SourceKind is not (ThreatSourceKinds.RssFeed or ThreatSourceKinds.CisaKev or ThreatSourceKinds.Crime))
            throw new ArgumentException("source_kind is unsupported.", nameof(state));
        if (state.LastAttemptAt == default)
            throw new ArgumentException("last_attempt_at is required.", nameof(state));
        if (state.LastFailureKind is not null && state.LastFailureKind is not (
            ThreatSourceFailureKinds.Timeout or ThreatSourceFailureKinds.Transport or ThreatSourceFailureKinds.Http
            or ThreatSourceFailureKinds.Parse or ThreatSourceFailureKinds.Provider))
            throw new ArgumentException("last_failure_kind is unsupported.", nameof(state));
        if (state.LastHttpStatus is < 100 or > 599)
            throw new ArgumentOutOfRangeException(nameof(state), "last_http_status must be between 100 and 599.");
        if (state.LastDurationMs is < 0 || state.ItemsSeen is < 0 || state.ItemsAdded is < 0)
            throw new ArgumentOutOfRangeException(nameof(state), "Durations and item counts must be non-negative.");
    }

    private static ThreatSourceSyncState Read(SqliteDataReader reader) => new(
        reader.GetString(0),
        reader.GetString(1),
        ReadDateTime(reader, 2)!.Value,
        ReadDateTime(reader, 3),
        ReadString(reader, 4),
        ReadInt32(reader, 5),
        ReadInt32(reader, 6),
        ReadInt32(reader, 7),
        ReadInt32(reader, 8));

    private static void AddNullable(SqliteCommand command, string name, object? value) =>
        command.Parameters.AddWithValue(name, value ?? DBNull.Value);

    private static void AddNullableDate(SqliteCommand command, string name, DateTime? value) =>
        command.Parameters.AddWithValue(name, value is { } date ? FormatDate(date) : DBNull.Value);

    private static string FormatDate(DateTime value) =>
        value.ToString(NocIfcDbContext.SqlAlchemyDateTimeFormat, CultureInfo.InvariantCulture);

    private static DateTime? ReadDateTime(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : DateTime.SpecifyKind(reader.GetDateTime(ordinal), DateTimeKind.Unspecified);

    private static string? ReadString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private static int? ReadInt32(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetInt32(ordinal);
}
