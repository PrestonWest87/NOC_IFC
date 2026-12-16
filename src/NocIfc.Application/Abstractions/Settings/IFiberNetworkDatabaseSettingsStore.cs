namespace NocIfc.Application.Abstractions.Settings;

public interface IFiberNetworkDatabaseSettingsStore
{
    Task<FiberNetworkDatabaseSettingsStorage> GetAsync(CancellationToken cancellationToken);
    Task<string?> GetPasswordForProviderAsync(CancellationToken cancellationToken);
    Task SaveConnectionAsync(
        string connectionJson,
        string? password,
        bool clearPassword,
        string updatedBy,
        int actorUserId,
        CancellationToken cancellationToken);
    Task SaveTablesAsync(
        string tablesJson,
        string updatedBy,
        int actorUserId,
        CancellationToken cancellationToken);
}

public sealed record FiberNetworkDatabaseSettingsStorage(
    string? ConnectionJson,
    string? TablesJson,
    bool PasswordConfigured);
