using NocIfc.Application.Abstractions.Settings;

namespace NocIfc.Application.Features.Settings;

public sealed record FiberNetworkDatabaseConnectionUpdate(
    SqlServerConnectionInfo Connection,
    string? Password,
    bool ClearPassword);

public sealed record FiberNetworkTableDefinition(
    string Id,
    string Name,
    string SchemaName,
    string TableName,
    string LayerType,
    string SchemaJson);

public sealed record FiberNetworkDatabaseSettingsView(
    SqlServerConnectionInfo? Connection,
    IReadOnlyList<FiberNetworkTableDefinition> Tables,
    bool PasswordConfigured);
