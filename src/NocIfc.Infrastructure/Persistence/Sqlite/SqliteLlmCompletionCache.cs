using System.Globalization;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Llm;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteLlmCompletionCache(SqliteConnectionFactory connections) : ILlmCompletionCache
{
    private const int MaximumEntries = 512;
    private const int MaximumProviderCharacters = 64;
    private const int MaximumModelCharacters = 256;
    private const int MaximumCompletionCharacters = 1_000_000;

    public async Task<CachedLlmCompletion?> GetAsync(
        string fingerprint,
        DateTime nowUtc,
        CancellationToken cancellationToken)
    {
        ValidateFingerprint(fingerprint);
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT completion_text, finish_reason
            FROM llm_completion_cache
            WHERE fingerprint = $fingerprint AND expires_at_utc > $now
            LIMIT 1
            """;
        command.Parameters.AddWithValue("$fingerprint", fingerprint);
        command.Parameters.AddWithValue("$now", FormatDate(nowUtc));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new CachedLlmCompletion(
                reader.GetString(0),
                reader.IsDBNull(1) ? null : reader.GetString(1))
            : null;
    }

    public async Task StoreAsync(
        string fingerprint,
        string provider,
        string model,
        string content,
        string? finishReason,
        DateTime createdAtUtc,
        DateTime expiresAtUtc,
        CancellationToken cancellationToken)
    {
        ValidateFingerprint(fingerprint);
        ArgumentException.ThrowIfNullOrWhiteSpace(provider);
        ArgumentException.ThrowIfNullOrWhiteSpace(model);
        ArgumentNullException.ThrowIfNull(content);
        if (provider.Length > MaximumProviderCharacters
            || model.Length > MaximumModelCharacters
            || content.Length > MaximumCompletionCharacters)
        {
            throw new ArgumentOutOfRangeException(
                nameof(content),
                "The LLM cache entry exceeds its supported metadata or completion size.");
        }
        if (expiresAtUtc <= createdAtUtc)
        {
            throw new ArgumentOutOfRangeException(nameof(expiresAtUtc));
        }

        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await using (var prune = connection.CreateCommand())
        {
            prune.Transaction = (SqliteTransaction)transaction;
            prune.CommandText = """
                DELETE FROM llm_completion_cache
                WHERE expires_at_utc <= $now
                """;
            prune.Parameters.AddWithValue("$now", FormatDate(createdAtUtc));
            await prune.ExecuteNonQueryAsync(cancellationToken);
        }

        await using (var command = connection.CreateCommand())
        {
            command.Transaction = (SqliteTransaction)transaction;
            command.CommandText = """
                INSERT INTO llm_completion_cache (
                    fingerprint, provider, model, completion_text, finish_reason,
                    created_at_utc, expires_at_utc)
                VALUES ($fingerprint, $provider, $model, $content, $finish_reason,
                    $created_at, $expires_at)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    provider = excluded.provider,
                    model = excluded.model,
                    completion_text = excluded.completion_text,
                    finish_reason = excluded.finish_reason,
                    created_at_utc = excluded.created_at_utc,
                    expires_at_utc = excluded.expires_at_utc
                """;
            command.Parameters.AddWithValue("$fingerprint", fingerprint);
            command.Parameters.AddWithValue("$provider", provider);
            command.Parameters.AddWithValue("$model", model);
            command.Parameters.AddWithValue("$content", content);
            command.Parameters.AddWithValue("$finish_reason", (object?)finishReason ?? DBNull.Value);
            command.Parameters.AddWithValue("$created_at", FormatDate(createdAtUtc));
            command.Parameters.AddWithValue("$expires_at", FormatDate(expiresAtUtc));
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await using (var trim = connection.CreateCommand())
        {
            trim.Transaction = (SqliteTransaction)transaction;
            trim.CommandText = """
                DELETE FROM llm_completion_cache
                WHERE fingerprint NOT IN (
                    SELECT fingerprint
                    FROM llm_completion_cache
                    ORDER BY created_at_utc DESC, rowid DESC
                    LIMIT $maximum_entries
                )
                """;
            trim.Parameters.AddWithValue("$maximum_entries", MaximumEntries);
            await trim.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
    }

    private static void ValidateFingerprint(string fingerprint)
    {
        if (fingerprint.Length != 64 || fingerprint.Any(character => !Uri.IsHexDigit(character)))
        {
            throw new ArgumentException("The LLM cache fingerprint must be a SHA-256 hexadecimal value.", nameof(fingerprint));
        }
    }

    private static string FormatDate(DateTime value) =>
        DateTime.SpecifyKind(value, DateTimeKind.Unspecified)
            .ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
}
