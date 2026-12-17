namespace NocIfc.Application.Abstractions.Settings;

public interface ISqlServerReadOnlyMetadataClient
{
    Task<SqlServerConnectionTestResult> TestConnectionAsync(
        SqlServerConnectionInfo connection,
        string password,
        CancellationToken cancellationToken);

    Task<SqlServerColumnDiscoveryResult> DiscoverColumnsAsync(
        SqlServerConnectionInfo connection,
        string password,
        string schemaName,
        string tableName,
        CancellationToken cancellationToken);
}

public enum SqlServerMetadataStatus
{
    Available,
    CredentialsNotConfigured,
    InvalidConfiguration,
    AuthenticationFailed,
    CertificateValidationFailed,
    ConnectionTimedOut,
    ServerUnreachable,
    Unavailable,
    TableNotFoundOrNotVisible,
    OverLimit,
    /// <summary>The fiber gateway process could not be reached or refused the API's token.</summary>
    GatewayUnavailable,
}

public sealed record SqlServerConnectionTestResult(SqlServerMetadataStatus Status, int? ProviderErrorNumber = null);

public sealed record SqlServerColumnMetadata(
    string Name,
    string DataType,
    bool Nullable,
    int OrdinalPosition,
    int? CharacterMaximumLength,
    int? NumericPrecision,
    int? NumericScale);

public sealed record SqlServerColumnDiscoveryResult(
    SqlServerMetadataStatus Status,
    IReadOnlyList<SqlServerColumnMetadata> Columns,
    int? ProviderErrorNumber = null);
