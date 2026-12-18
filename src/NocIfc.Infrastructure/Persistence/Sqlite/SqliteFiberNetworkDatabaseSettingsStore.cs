using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteFiberNetworkDatabaseSettingsStore(SqliteConnectionFactory connections)
    : IFiberNetworkDatabaseSettingsStore
{
    public async Task<FiberNetworkDatabaseSettingsStorage> GetAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT fiber_network_database_config_json,
                   fiber_network_database_tables_json,
                   CASE WHEN COALESCE(length(fiber_network_database_password), 0) > 0 THEN 1 ELSE 0 END
            FROM system_config
            ORDER BY id
            LIMIT 1
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return new FiberNetworkDatabaseSettingsStorage(null, null, false);
        }

        return new FiberNetworkDatabaseSettingsStorage(
            reader.IsDBNull(0) ? null : reader.GetString(0),
            reader.IsDBNull(1) ? null : reader.GetString(1),
            !reader.IsDBNull(2) && reader.GetInt64(2) != 0);
    }

    public async Task<string?> GetPasswordForProviderAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT fiber_network_database_password FROM system_config ORDER BY id LIMIT 1";
        var value = await command.ExecuteScalarAsync(cancellationToken);
        return value is null or DBNull ? null : Convert.ToString(value, CultureInfo.InvariantCulture);
    }

    public async Task SaveConnectionAsync(
        string connectionJson,
        string? password,
        bool clearPassword,
        string updatedBy,
        int actorUserId,
        CancellationToken cancellationToken)
    {
        if (connectionJson.Length > 16_384 || password?.Length > 2_048)
        {
            throw new ArgumentException("SQL Server connection settings exceed their storage bounds.");
        }

        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await EnsureConfigRowAsync(connection, cancellationToken);
        using var transaction = connection.BeginTransaction();
        var configId = await GetConfigIdAsync(connection, transaction, cancellationToken);

        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE system_config
                SET fiber_network_database_config_json = $config,
                    fiber_network_database_password = CASE
                        WHEN $clear_password = 1 THEN NULL
                        WHEN $password IS NOT NULL THEN $password
                        ELSE fiber_network_database_password
                    END,
                    updated_at_utc = $updated_at,
                    updated_by = $updated_by
                WHERE id = $id
                """;
            update.Parameters.AddWithValue("$config", connectionJson);
            update.Parameters.AddWithValue("$clear_password", clearPassword ? 1 : 0);
            update.Parameters.AddWithValue("$password", password is null ? DBNull.Value : password);
            update.Parameters.AddWithValue("$updated_at", UtcNowString());
            update.Parameters.AddWithValue("$updated_by", updatedBy);
            update.Parameters.AddWithValue("$id", configId);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }

        await InsertAuditAsync(
            connection,
            transaction,
            actorUserId,
            updatedBy,
            "fiber_network_database_connection_updated",
            password is not null || clearPassword
                ? ["fiber_network_database_config_json", "fiber_network_database_password"]
                : ["fiber_network_database_config_json"],
            cancellationToken);
        transaction.Commit();
    }

    public async Task SaveTablesAsync(
        string tablesJson,
        string updatedBy,
        int actorUserId,
        CancellationToken cancellationToken)
    {
        if (tablesJson.Length > 1_000_000)
        {
            throw new ArgumentException("SQL Server table mappings exceed their storage bound.");
        }

        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await EnsureConfigRowAsync(connection, cancellationToken);
        using var transaction = connection.BeginTransaction();
        var configId = await GetConfigIdAsync(connection, transaction, cancellationToken);

        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE system_config
                SET fiber_network_database_tables_json = $tables,
                    updated_at_utc = $updated_at,
                    updated_by = $updated_by
                WHERE id = $id
                """;
            update.Parameters.AddWithValue("$tables", tablesJson);
            update.Parameters.AddWithValue("$updated_at", UtcNowString());
            update.Parameters.AddWithValue("$updated_by", updatedBy);
            update.Parameters.AddWithValue("$id", configId);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }

        await InsertAuditAsync(
            connection,
            transaction,
            actorUserId,
            updatedBy,
            "fiber_network_database_tables_updated",
            ["fiber_network_database_tables_json"],
            cancellationToken);
        transaction.Commit();
    }

    private static async Task EnsureConfigRowAsync(SqliteConnection connection, CancellationToken cancellationToken)
    {
        await using var exists = connection.CreateCommand();
        exists.CommandText = "SELECT 1 FROM system_config ORDER BY id LIMIT 1";
        if (await exists.ExecuteScalarAsync(cancellationToken) is null)
        {
            await SqliteApplicationSettingsStore.InsertDefaultsAsync(
                connection,
                new GlobalApplicationSettingsUpdate(null, null, null, null, null, null, null),
                cancellationToken);
        }
    }

    private static async Task<long> GetConfigIdAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT id FROM system_config ORDER BY id LIMIT 1";
        var value = await command.ExecuteScalarAsync(cancellationToken);
        return value is null or DBNull
            ? throw new InvalidOperationException("Unable to initialize application settings.")
            : Convert.ToInt64(value, CultureInfo.InvariantCulture);
    }

    private static async Task InsertAuditAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int actorUserId,
        string updatedBy,
        string eventType,
        string[] fields,
        CancellationToken cancellationToken)
    {
        await using var audit = connection.CreateCommand();
        audit.Transaction = transaction;
        audit.CommandText = """
            INSERT INTO account_audit_events
                (actor_user_id, subject_user_id, event_type, event_detail, created_at)
            VALUES ($actor_id, NULL, $event_type, $detail, $created_at)
            """;
        audit.Parameters.AddWithValue("$actor_id", actorUserId);
        audit.Parameters.AddWithValue("$event_type", eventType);
        audit.Parameters.AddWithValue("$detail", JsonSerializer.Serialize(new
        {
            changed_fields = fields,
            updated_by = updatedBy,
        }));
        audit.Parameters.AddWithValue("$created_at", UtcNowString());
        await audit.ExecuteNonQueryAsync(cancellationToken);
    }

    private static string UtcNowString() =>
        DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
}
