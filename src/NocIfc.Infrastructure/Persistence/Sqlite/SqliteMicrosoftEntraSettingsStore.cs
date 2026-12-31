using System.Globalization;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteMicrosoftEntraSettingsStore(SqliteConnectionFactory connections) : IMicrosoftEntraSettingsStore
{
    public async Task<MicrosoftEntraConfiguration?> GetAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT enabled, tenant_id, client_id, client_secret, redirect_uri
            FROM microsoft_sso_settings
            WHERE id = 1
            """;

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new MicrosoftEntraConfiguration(
            reader.GetBoolean(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetString(3),
            reader.GetString(4));
    }

    public async Task SaveAsync(
        MicrosoftEntraConfiguration settings,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO microsoft_sso_settings
                (id, enabled, tenant_id, client_id, client_secret, redirect_uri, updated_at)
            VALUES
                (1, $enabled, $tenant_id, $client_id, $client_secret, $redirect_uri, $updated_at)
            ON CONFLICT(id) DO UPDATE SET
                enabled = excluded.enabled,
                tenant_id = excluded.tenant_id,
                client_id = excluded.client_id,
                client_secret = excluded.client_secret,
                redirect_uri = excluded.redirect_uri,
                updated_at = excluded.updated_at
            """;
        command.Parameters.AddWithValue("$enabled", settings.Enabled);
        command.Parameters.AddWithValue("$tenant_id", settings.TenantId);
        command.Parameters.AddWithValue("$client_id", settings.ClientId);
        command.Parameters.AddWithValue("$client_secret", settings.ClientSecret);
        command.Parameters.AddWithValue("$redirect_uri", settings.CallbackUri);
        command.Parameters.AddWithValue("$updated_at", DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task ResetAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM microsoft_sso_settings WHERE id = 1";
        await command.ExecuteNonQueryAsync(cancellationToken);
    }
}
