using System.Text.Json;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Application.Abstractions.FiberIncidents;

/// <summary>
/// HTTP contract between the API and the fiber gateway (the only process that connects to the fiber SQL Server).
/// The gateway keeps no settings: each request carries the saved settings it needs. Results reuse the port records.
/// </summary>
public static class FiberGatewayProtocol
{
    public const string TokenHeader = "X-Fiber-Gateway-Token";
    public const string RouteTracePath = "/v1/route-trace";
    public const string NetworkLayerPath = "/v1/network-layer";
    public const string TestConnectionPath = "/v1/test-connection";
    public const string DiscoverColumnsPath = "/v1/discover-columns";
    public const string TopologyDiagnosticsPath = "/v1/topology-diagnostics";
    public static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
}

/// <summary>The stored settings as the API keeps them: connection and table JSON plus the SQL password.</summary>
public sealed record FiberGatewaySettings(string? ConnectionJson, string? TablesJson, string? Password);

public sealed record FiberGatewayRouteRequest(FiberGatewaySettings Settings, FiberRouteQuery Query);

public sealed record FiberGatewayLayerRequest(FiberGatewaySettings Settings, FiberNetworkBounds Bounds);

public sealed record FiberGatewayConnectionRequest(SqlServerConnectionInfo Connection, string Password);

public sealed record FiberGatewayColumnsRequest(
    SqlServerConnectionInfo Connection,
    string Password,
    string SchemaName,
    string TableName);

public sealed record FiberGatewayTopologyRequest(
    SqlServerConnectionInfo Connection,
    string Password,
    FiberNetworkTableDefinition PointTable,
    FiberNetworkTableDefinition CableTable);
