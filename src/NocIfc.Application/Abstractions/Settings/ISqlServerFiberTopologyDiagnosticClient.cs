using NocIfc.Application.Features.Settings;

namespace NocIfc.Application.Abstractions.Settings;

public interface ISqlServerFiberTopologyDiagnosticClient
{
    Task<SqlServerTopologyDiagnosticResult> DiagnoseAsync(
        SqlServerConnectionInfo connection,
        string password,
        FiberNetworkTableDefinition pointTable,
        FiberNetworkTableDefinition cableTable,
        CancellationToken cancellationToken);
}

public enum SqlServerTopologyDiagnosticStatus
{
    Available,
    CredentialsNotConfigured,
    InvalidConfiguration,
    AuthenticationFailed,
    Unavailable,
}

public sealed record SqlServerTopologyEndpointMatch(
    string CableId,
    string? SpanNumber,
    string? SectionId,
    string Endpoint,
    string? PointId,
    string? PointName,
    string? PointKindCode);

public sealed record SqlServerTopologyDiagnosticResult(
    SqlServerTopologyDiagnosticStatus Status,
    int CableRowsChecked,
    int StartEndpointsMatched,
    int StartEndpointsUnmatched,
    int EndEndpointsMatched,
    int EndEndpointsUnmatched,
    int AmbiguousEndpoints,
    bool Truncated,
    IReadOnlyList<SqlServerTopologyEndpointMatch> Examples,
    int? ProviderErrorNumber = null,
    string? Message = null);
