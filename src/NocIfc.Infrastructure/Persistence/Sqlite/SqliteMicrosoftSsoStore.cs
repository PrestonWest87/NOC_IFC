using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteMicrosoftSsoStore(SqliteConnectionFactory connections) : IMicrosoftSsoStore
{
    public async Task<bool> CreateFlowAsync(
        string codeHash,
        string browserBindingHash,
        string tenantId,
        string objectId,
        DateTime createdAt,
        DateTime expiresAt,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();

        await using (var cleanup = connection.CreateCommand())
        {
            cleanup.Transaction = transaction;
            cleanup.CommandText = "DELETE FROM microsoft_sso_flows WHERE expires_at <= $now";
            cleanup.Parameters.AddWithValue("$now", FormatDatabaseDate(createdAt));
            await cleanup.ExecuteNonQueryAsync(cancellationToken);
        }

        bool isLinked;
        await using (var lookup = connection.CreateCommand())
        {
            lookup.Transaction = transaction;
            lookup.CommandText = """
                SELECT EXISTS (
                    SELECT 1 FROM microsoft_sso_identities
                    WHERE tenant_id = $tenant_id AND object_id = $object_id
                )
                """;
            lookup.Parameters.AddWithValue("$tenant_id", tenantId);
            lookup.Parameters.AddWithValue("$object_id", objectId);
            isLinked = Convert.ToInt64(await lookup.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture) != 0;
        }

        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO microsoft_sso_flows
                    (code_hash, binding_hash, tenant_id, object_id, created_at, expires_at, failed_link_attempts)
                VALUES ($code_hash, $binding_hash, $tenant_id, $object_id, $created_at, $expires_at, 0)
                """;
            insert.Parameters.AddWithValue("$code_hash", codeHash);
            insert.Parameters.AddWithValue("$binding_hash", browserBindingHash);
            insert.Parameters.AddWithValue("$tenant_id", tenantId);
            insert.Parameters.AddWithValue("$object_id", objectId);
            insert.Parameters.AddWithValue("$created_at", FormatDatabaseDate(createdAt));
            insert.Parameters.AddWithValue("$expires_at", FormatDatabaseDate(expiresAt));
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        transaction.Commit();
        return !isLinked;
    }

    public async Task<int?> RedeemForSessionAsync(
        string codeHash,
        string browserBindingHash,
        string sessionTokenHash,
        DateTime now,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var nowText = FormatDatabaseDate(now);

        int userId;
        await using (var lookup = connection.CreateCommand())
        {
            lookup.Transaction = transaction;
            lookup.CommandText = """
                SELECT identity.user_id
                FROM microsoft_sso_flows AS flow
                JOIN microsoft_sso_identities AS identity
                  ON identity.tenant_id = flow.tenant_id AND identity.object_id = flow.object_id
                JOIN users AS user ON user.id = identity.user_id
                WHERE flow.code_hash = $code_hash
                  AND flow.binding_hash = $binding_hash
                  AND flow.consumed_at IS NULL
                  AND flow.expires_at > $now
                  AND user.is_active = 1
                LIMIT 1
                """;
            lookup.Parameters.AddWithValue("$code_hash", codeHash);
            lookup.Parameters.AddWithValue("$binding_hash", browserBindingHash);
            lookup.Parameters.AddWithValue("$now", nowText);
            var value = await lookup.ExecuteScalarAsync(cancellationToken);
            if (value is null or DBNull)
            {
                return null;
            }

            userId = Convert.ToInt32(value, CultureInfo.InvariantCulture);
        }

        await using (var consume = connection.CreateCommand())
        {
            consume.Transaction = transaction;
            consume.CommandText = """
                UPDATE microsoft_sso_flows
                SET consumed_at = $now
                WHERE code_hash = $code_hash AND binding_hash = $binding_hash
                  AND consumed_at IS NULL AND expires_at > $now
                  AND EXISTS (
                      SELECT 1 FROM microsoft_sso_identities AS identity
                      JOIN users AS user ON user.id = identity.user_id
                      WHERE identity.tenant_id = microsoft_sso_flows.tenant_id
                        AND identity.object_id = microsoft_sso_flows.object_id
                        AND identity.user_id = $user_id
                        AND user.is_active = 1
                  )
                """;
            consume.Parameters.AddWithValue("$now", nowText);
            consume.Parameters.AddWithValue("$code_hash", codeHash);
            consume.Parameters.AddWithValue("$binding_hash", browserBindingHash);
            consume.Parameters.AddWithValue("$user_id", userId);
            if (await consume.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                return null;
            }
        }

        if (await UpdateLastLoginAsync(connection, transaction, userId, nowText, null, cancellationToken) != 1)
        {
            return null;
        }

        await InsertSessionAsync(connection, transaction, userId, sessionTokenHash, nowText, cancellationToken);
        transaction.Commit();
        return userId;
    }

    public async Task<int?> LinkAndCreateSessionAsync(
        string codeHash,
        string browserBindingHash,
        LoginCredential credential,
        string sessionTokenHash,
        DateTime now,
        int maximumAttempts,
        CancellationToken cancellationToken)
    {
        if (maximumAttempts < 1 || string.IsNullOrEmpty(credential.PasswordHash))
        {
            return null;
        }

        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var nowText = FormatDatabaseDate(now);

        string tenantId;
        string objectId;
        await using (var flow = connection.CreateCommand())
        {
            flow.Transaction = transaction;
            flow.CommandText = """
                SELECT tenant_id, object_id
                FROM microsoft_sso_flows
                WHERE code_hash = $code_hash AND binding_hash = $binding_hash AND consumed_at IS NULL
                  AND expires_at > $now AND failed_link_attempts < $maximum_attempts
                LIMIT 1
                """;
            flow.Parameters.AddWithValue("$code_hash", codeHash);
            flow.Parameters.AddWithValue("$binding_hash", browserBindingHash);
            flow.Parameters.AddWithValue("$now", nowText);
            flow.Parameters.AddWithValue("$maximum_attempts", maximumAttempts);
            await using var reader = await flow.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return null;
            }

            tenantId = reader.GetString(0);
            objectId = reader.GetString(1);
        }

        if (await UpdateLastLoginAsync(
                connection, transaction, credential.Id, nowText, credential.PasswordHash, cancellationToken) != 1)
        {
            return null;
        }

        try
        {
            await using (var link = connection.CreateCommand())
            {
                link.Transaction = transaction;
                link.CommandText = """
                    INSERT INTO microsoft_sso_identities (user_id, tenant_id, object_id, linked_at)
                    SELECT $user_id, $tenant_id, $object_id, $linked_at
                    WHERE NOT EXISTS (
                        SELECT 1 FROM microsoft_sso_identities
                        WHERE user_id = $user_id
                           OR (tenant_id = $tenant_id AND object_id = $object_id)
                    )
                    """;
                link.Parameters.AddWithValue("$user_id", credential.Id);
                link.Parameters.AddWithValue("$tenant_id", tenantId);
                link.Parameters.AddWithValue("$object_id", objectId);
                link.Parameters.AddWithValue("$linked_at", nowText);
                if (await link.ExecuteNonQueryAsync(cancellationToken) != 1)
                {
                    return null;
                }
            }

            await using (var consume = connection.CreateCommand())
            {
                consume.Transaction = transaction;
                consume.CommandText = """
                    UPDATE microsoft_sso_flows SET consumed_at = $now
                    WHERE code_hash = $code_hash AND binding_hash = $binding_hash AND consumed_at IS NULL
                      AND expires_at > $now AND failed_link_attempts < $maximum_attempts
                    """;
                consume.Parameters.AddWithValue("$now", nowText);
                consume.Parameters.AddWithValue("$code_hash", codeHash);
                consume.Parameters.AddWithValue("$binding_hash", browserBindingHash);
                consume.Parameters.AddWithValue("$maximum_attempts", maximumAttempts);
                if (await consume.ExecuteNonQueryAsync(cancellationToken) != 1)
                {
                    return null;
                }
            }

            await InsertSessionAsync(connection, transaction, credential.Id, sessionTokenHash, nowText, cancellationToken);
            await RecordLinkAuditAsync(connection, transaction, credential.Id, nowText, cancellationToken);
            transaction.Commit();
            return credential.Id;
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
        {
            return null;
        }
    }

    public async Task RecordFailedLinkAttemptAsync(
        string codeHash,
        string browserBindingHash,
        DateTime now,
        int maximumAttempts,
        CancellationToken cancellationToken)
    {
        if (maximumAttempts < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumAttempts));
        }

        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var update = connection.CreateCommand();
        update.CommandText = """
            UPDATE microsoft_sso_flows
            SET failed_link_attempts = failed_link_attempts + 1,
                consumed_at = CASE
                    WHEN failed_link_attempts + 1 >= $maximum_attempts THEN $now
                    ELSE consumed_at
                END
            WHERE code_hash = $code_hash AND binding_hash = $binding_hash
              AND consumed_at IS NULL AND expires_at > $now
            """;
        update.Parameters.AddWithValue("$maximum_attempts", maximumAttempts);
        update.Parameters.AddWithValue("$now", FormatDatabaseDate(now));
        update.Parameters.AddWithValue("$code_hash", codeHash);
        update.Parameters.AddWithValue("$binding_hash", browserBindingHash);
        await update.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<int> UpdateLastLoginAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int userId,
        string now,
        string? expectedPasswordHash,
        CancellationToken cancellationToken)
    {
        await using var update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText = expectedPasswordHash is null
            ? "UPDATE users SET last_login_at = $now, last_activity_at = $now WHERE id = $user_id AND is_active = 1"
            : """
              UPDATE users SET last_login_at = $now, last_activity_at = $now
              WHERE id = $user_id AND is_active = 1 AND password_hash = $password_hash
              """;
        update.Parameters.AddWithValue("$now", now);
        update.Parameters.AddWithValue("$user_id", userId);
        if (expectedPasswordHash is not null)
        {
            update.Parameters.AddWithValue("$password_hash", expectedPasswordHash);
        }

        return await update.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task InsertSessionAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int userId,
        string sessionTokenHash,
        string now,
        CancellationToken cancellationToken)
    {
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = "INSERT INTO user_sessions (user_id, token, created_at) VALUES ($user_id, $token, $now)";
        insert.Parameters.AddWithValue("$user_id", userId);
        insert.Parameters.AddWithValue("$token", sessionTokenHash);
        insert.Parameters.AddWithValue("$now", now);
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task RecordLinkAuditAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int userId,
        string now,
        CancellationToken cancellationToken)
    {
        await using var audit = connection.CreateCommand();
        audit.Transaction = transaction;
        audit.CommandText = """
            INSERT INTO account_audit_events
                (actor_user_id, subject_user_id, event_type, event_detail, created_at)
            VALUES ($user_id, $user_id, 'microsoft_sso_linked', $detail, $now)
            """;
        audit.Parameters.AddWithValue("$user_id", userId);
        audit.Parameters.AddWithValue("$detail", JsonSerializer.Serialize(new { provider = "microsoft_entra" }));
        audit.Parameters.AddWithValue("$now", now);
        await audit.ExecuteNonQueryAsync(cancellationToken);
    }

    private static string FormatDatabaseDate(DateTime value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
}
