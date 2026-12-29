using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteApplicationBrandingStore(SqliteConnectionFactory connections) : IApplicationBrandingStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public async Task<BrandingSettings?> GetAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT branding_settings_json FROM system_config ORDER BY id LIMIT 1";
        var value = await command.ExecuteScalarAsync(cancellationToken);
        if (value is null or DBNull) return null;
        return JsonSerializer.Deserialize<BrandingSettings>(Convert.ToString(value) ?? "", JsonOptions);
    }

    public async Task SaveAsync(BrandingSettings settings, string updatedBy, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        var json = JsonSerializer.Serialize(settings, JsonOptions);

        await using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE system_config
            SET branding_settings_json = $settings,
                updated_at_utc = $updated_at,
                updated_by = $updated_by
            WHERE id = (SELECT id FROM system_config ORDER BY id LIMIT 1)
            """;
        command.Parameters.AddWithValue("$settings", json);
        command.Parameters.AddWithValue("$updated_at", DateTime.UtcNow);
        command.Parameters.AddWithValue("$updated_by", updatedBy);
        var updated = await command.ExecuteNonQueryAsync(cancellationToken);
        if (updated > 0) return;

        await SqliteApplicationSettingsStore.InsertDefaultsAsync(
            connection,
            new GlobalApplicationSettingsUpdate(null, null, null, null, null, null, null),
            cancellationToken);

        command.Parameters.Clear();
        command.CommandText = """
            UPDATE system_config
            SET branding_settings_json = $settings,
                updated_at_utc = $updated_at,
                updated_by = $updated_by
            WHERE id = (SELECT id FROM system_config ORDER BY id LIMIT 1)
            """;
        command.Parameters.AddWithValue("$settings", json);
        command.Parameters.AddWithValue("$updated_at", DateTime.UtcNow);
        command.Parameters.AddWithValue("$updated_by", updatedBy);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }
}
