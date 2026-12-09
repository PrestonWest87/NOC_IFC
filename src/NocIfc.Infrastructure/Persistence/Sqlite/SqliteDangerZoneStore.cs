using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteDangerZoneStore(SqliteConnectionFactory connections) : IDangerZoneStore
{
    private static readonly JsonSerializerOptions LastRunJson = new(JsonSerializerDefaults.Web);
    private static readonly HashSet<string> DeleteRecordTables =
        ["keywords", "feed_sources", "users", "roles", "saved_reports"];
    private static readonly HashSet<string> ClearableTables =
        ["cloud_outages", "monitored_locations", "articles", "extracted_iocs", "feed_sources", "keywords"];

    public async Task DeleteRecordAsync(string tableName, int recordId, CancellationToken cancellationToken)
    {
        if (!DeleteRecordTables.Contains(tableName)) throw new ArgumentException("Model is not available for deletion.");
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"DELETE FROM {tableName} WHERE id = $id";
        command.Parameters.AddWithValue("$id", recordId);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task ClearTablesAsync(IReadOnlyList<string> tableNames, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var tables = tableNames.Distinct(StringComparer.Ordinal).ToArray();
        if (tables.Any(table => !ClearableTables.Contains(table)))
        {
            throw new ArgumentException("One or more tables are not available for clearing.");
        }
        if (tables.Length == 0) return;
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        if (tables.Contains("monitored_locations", StringComparer.Ordinal))
        {
            var siteIds = new List<int>();
            await using (var sites = connection.CreateCommand())
            {
                sites.Transaction = transaction;
                sites.CommandText = """
                    SELECT id FROM monitored_locations AS l
                    WHERE EXISTS (SELECT 1 FROM equipment WHERE site_id = l.id)
                       OR EXISTS (SELECT 1 FROM personnel WHERE site_id = l.id)
                       OR EXISTS (SELECT 1 FROM system_config WHERE resource_home_base_site_id = l.id)
                    """;
                await using var reader = await sites.ExecuteReaderAsync(cancellationToken);
                while (await reader.ReadAsync(cancellationToken)) siteIds.Add(reader.GetInt32(0));
            }
            foreach (var siteId in siteIds)
            {
                await SqliteResourceStore.ReturnSiteReferencesToHomeBaseAsync(
                    connection, transaction, siteId, "all monitored sites were cleared", actor, cancellationToken);
            }
            await ExecuteAsync(connection, transaction,
                "DELETE FROM monitored_location_contacts", cancellationToken);
            await ExecuteAsync(connection, transaction,
                "DELETE FROM resource_site_statuses", cancellationToken);
        }
        foreach (var table in tables)
        {
            await ExecuteAsync(connection, transaction, $"DELETE FROM {table}", cancellationToken);
        }
        transaction.Commit();
    }

    public Task ClearCrimeDataAsync(CancellationToken cancellationToken) =>
        ClearOneTableAsync("crime_incidents", cancellationToken);

    public async Task ClearWeatherDataAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await ExecuteAsync(connection, transaction, "DELETE FROM regional_hazards", cancellationToken);
        await ExecuteAsync(connection, transaction, "DELETE FROM geojson_cache", cancellationToken);
        await ExecuteAsync(connection, transaction,
            "UPDATE monitored_locations SET current_spc_risk = 'None'", cancellationToken);
        transaction.Commit();
    }

    public Task ClearTimelineEventsAsync(CancellationToken cancellationToken) =>
        ClearOneTableAsync("timeline_events", cancellationToken);

    public Task ClearActiveAlertsAsync(CancellationToken cancellationToken) =>
        ClearOneTableAsync("solarwinds_alerts", cancellationToken);

    // Retention runs as many short write transactions instead of one long one: SQLite allows a single writer, so a
    // long purge would block escalation, webhook ingestion, and every other job until it committed. Each batch holds
    // the write lock briefly, and the pause between batches lets waiting writers in first.
    private const int DeleteBatchRows = 1000;
    private const int VacuumPagesPerStep = 2000;
    private static readonly TimeSpan BatchPause = TimeSpan.FromMilliseconds(50);

    public async Task RunDatabaseMaintenanceAsync(DateTime nowUtc, CancellationToken cancellationToken)
    {
        var hours12 = FormatDate(nowUtc.AddHours(-12));
        var hours24 = FormatDate(nowUtc.AddHours(-24));
        var hours48 = FormatDate(nowUtc.AddHours(-48));
        var hours72 = FormatDate(nowUtc.AddHours(-72));
        var days3 = FormatDate(nowUtc.AddDays(-3));
        var days7 = FormatDate(nowUtc.AddDays(-7));
        var days10 = FormatDate(nowUtc.AddDays(-10));
        var days14 = FormatDate(nowUtc.AddDays(-14));
        var days30 = FormatDate(nowUtc.AddDays(-30));
        var days90 = FormatDate(nowUtc.AddDays(-90));
        var days365 = FormatDate(nowUtc.AddDays(-365));
        var startedAt = DateTimeOffset.UtcNow;
        var bytesBefore = DatabaseBytes();
        var rowsDeleted = new SortedDictionary<string, long>(StringComparer.Ordinal);
        string status = "completed";
        string? error = null;
        try
        {
            await PurgeAndCompactAsync();
        }
        catch (OperationCanceledException)
        {
            status = "cancelled";
            throw;
        }
        catch (Exception exception)
        {
            (status, error) = ("failed", exception.Message.Length > 500 ? exception.Message[..500] : exception.Message);
            throw;
        }
        finally
        {
            WriteLastRun(new DatabaseMaintenanceRun(
                startedAt, DateTimeOffset.UtcNow, status, error, bytesBefore, DatabaseBytes(), rowsDeleted));
        }

        async Task PurgeAndCompactAsync()
        {
            await using var connection = connections.Create();
            await connection.OpenAsync(cancellationToken);
            async Task Purge(string table, string where, params (string Name, object Value)[] parameters)
            {
                var deleted = await DeleteInBatchesAsync(connection, table, where, cancellationToken, parameters);
                if (deleted > 0) rowsDeleted[table] = rowsDeleted.GetValueOrDefault(table) + deleted;
            }

            await Purge("articles", "score < 50 AND published_date < $cutoff AND COALESCE(is_pinned, 0) = 0", ("$cutoff", days3));
            await Purge("articles", "published_date < $cutoff AND COALESCE(is_pinned, 0) = 0", ("$cutoff", days7));
            // Unresolved alerts are never deleted: they drive the board and site map for as long as the outage lasts.
            await Purge("solarwinds_alerts", "status = 'Resolved' AND COALESCE(resolved_at, received_at) < $cutoff", ("$cutoff", days7));
            await Purge("alert_trigger_daily", "trigger_date < $cutoff", ("$cutoff", days365));
            await Purge("regional_hazards", "status != 'active' AND updated_at < $cutoff", ("$cutoff", hours48));
            await Purge("regional_outages", "detected_at < $cutoff", ("$cutoff", hours12));
            await Purge("bgp_anomalies", "detected_at < $cutoff", ("$cutoff", hours12));
            await Purge("dashboard_metric_history", "recorded_hour < $cutoff", ("$cutoff", days7));
            await Purge("cve_items", "date_added < $cutoff", ("$cutoff", FormatDate(nowUtc.AddDays(-CisaKevSyncCommands.RetentionDays))));
            await Purge("cloud_outages", "is_resolved = 1 AND updated_at < $cutoff", ("$cutoff", hours24));
            await Purge("cloud_outages", "is_resolved = 0 AND updated_at < $cutoff", ("$cutoff", days14));
            await Purge("crime_incidents", "timestamp < $cutoff", ("$cutoff", days7));
            await Purge("internal_risk_snapshots", "timestamp < $cutoff", ("$cutoff", days30));
            await Purge("timeline_events", "timestamp < $cutoff", ("$cutoff", days7));
            await Purge("daily_briefings", "report_date < $cutoff", ("$cutoff", days10));
            await Purge("daily_threat_scores", "record_date < $cutoff", ("$cutoff", days30));
            await Purge("saved_reports", "created_at < $cutoff", ("$cutoff", days30));
            await Purge("account_audit_events", "created_at < $cutoff", ("$cutoff", days30));
            await Purge("shift_logs", "is_deleted = 1 AND created_at < $cutoff", ("$cutoff", days30));
            // Finished messages older than 30 days go, except the ancestors of a kept message, so follow-up links stay valid.
            // Scheduled and recurring messages are kept while live; their old delivery rows still age out.
            await Purge("operational_emails", """
                id NOT IN (
                    WITH RECURSIVE keep(id) AS (
                        SELECT id FROM operational_emails
                        WHERE status IN ('scheduled', 'active', 'processing', 'sending') OR updated_at >= $cutoff
                        UNION
                        SELECT child.parent_email_id FROM operational_emails child JOIN keep ON child.id = keep.id
                        WHERE child.parent_email_id IS NOT NULL)
                    SELECT id FROM keep)
                """, ("$cutoff", days30));
            await Purge("operational_email_deliveries",
                "attempted_at < $cutoff OR operational_email_id NOT IN (SELECT id FROM operational_emails)", ("$cutoff", days30));
            await Purge("operational_email_attachments", "operational_email_id NOT IN (SELECT id FROM operational_emails)");
            await Purge("elastic_events", "timestamp < $cutoff", ("$cutoff", hours72));
            await Purge("user_sessions", "created_at IS NULL OR created_at < $cutoff",
                ("$cutoff", FormatDate(nowUtc - SqliteUserSessionResolver.SessionLifetime)));
            await Purge("failed_login_attempts", "attempted_at < $cutoff", ("$cutoff", hours24));
            await Purge("password_reset_tokens", "(expires_at < $now OR used_at IS NOT NULL) AND created_at < $cutoff",
                ("$now", FormatDate(nowUtc)), ("$cutoff", days30));
            // The two status updates touch only a handful of rows, so each is one short statement.
            await ExecuteAsync(connection, null,
                "UPDATE password_reset_requests SET status = 'expired' WHERE status = 'pending_review' AND requested_at < $cutoff",
                cancellationToken, ("$cutoff", days30));
            await Purge("password_reset_requests", "status IN ('unmatched', 'denied', 'completed', 'expired') AND requested_at < $cutoff",
                ("$cutoff", days90));
            await ExecuteAsync(connection, null,
                "UPDATE email_change_requests SET status = 'expired' WHERE status = 'pending_verification' AND verification_expires_at < $now",
                cancellationToken, ("$now", FormatDate(nowUtc)));
            await Purge("email_change_requests", "status IN ('denied', 'completed', 'expired', 'conflict') AND requested_at < $cutoff",
                ("$cutoff", days90));
            await Purge("extracted_iocs", "article_id NOT IN (SELECT id FROM articles)");

            // incremental_vacuum returns freed pages to the filesystem (only once the migrator enabled auto_vacuum=INCREMENTAL;
            // otherwise freelist_count stays 0 here and the loop does nothing). It runs in steps for the same lock reason.
            while (await ScalarLongAsync(connection, "PRAGMA freelist_count", cancellationToken) > 0
                && await ScalarLongAsync(connection, "PRAGMA auto_vacuum", cancellationToken) == 2)
            {
                await ExecuteAsync(connection, null, $"PRAGMA incremental_vacuum({VacuumPagesPerStep})", cancellationToken);
                await Task.Delay(BatchPause, cancellationToken);
            }
            // TRUNCATE also shrinks the -wal file; while readers are active it reports busy without failing, and the next
            // hourly run retries.
            await ExecuteAsync(connection, null, "PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE);", cancellationToken);
        }
    }

    public DatabaseMaintenanceRun? GetLastDatabaseMaintenanceRun()
    {
        try
        {
            return File.Exists(LastRunPath)
                ? JsonSerializer.Deserialize<DatabaseMaintenanceRun>(File.ReadAllText(LastRunPath), LastRunJson)
                : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    // A file beside the database, not a table: the cleanup must not add writes of its own, and the record is shared by
    // the Worker (scheduled runs) and the API (manual runs) through the same data volume.
    private string LastRunPath => Path.Combine(Path.GetDirectoryName(connections.DatabasePath)!, "database-maintenance-last-run.json");

    private void WriteLastRun(DatabaseMaintenanceRun run)
    {
        try
        {
            var temporary = LastRunPath + ".tmp";
            File.WriteAllText(temporary, JsonSerializer.Serialize(run, LastRunJson));
            File.Move(temporary, LastRunPath, overwrite: true);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // The run record is informational; losing it must not fail the cleanup.
        }
    }

    private long DatabaseBytes() =>
        new[] { connections.DatabasePath, connections.DatabasePath + "-wal" }
            .Sum(path => File.Exists(path) ? new FileInfo(path).Length : 0);

    private static async Task<long> DeleteInBatchesAsync(
        SqliteConnection connection,
        string table,
        string where,
        CancellationToken cancellationToken,
        params (string Name, object Value)[] parameters)
    {
        var sql = $"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {where} LIMIT {DeleteBatchRows})";
        long total = 0;
        int deleted;
        while ((deleted = await ExecuteAsync(connection, null, sql, cancellationToken, parameters)) > 0)
        {
            total += deleted;
            if (deleted < DeleteBatchRows) break;
            await Task.Delay(BatchPause, cancellationToken);
        }
        return total;
    }

    private static async Task<long> ScalarLongAsync(SqliteConnection connection, string sql, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
    }

    private async Task ClearOneTableAsync(string tableName, CancellationToken cancellationToken)
    {
        var allowed = new HashSet<string>(StringComparer.Ordinal)
            { "crime_incidents", "timeline_events", "solarwinds_alerts" };
        if (!allowed.Contains(tableName)) throw new ArgumentException("Table is not available for clearing.");
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"DELETE FROM {tableName}";
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<int> ExecuteAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        string sql,
        CancellationToken cancellationToken,
        params (string Name, object Value)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        return await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static string FormatDate(DateTime value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
}
