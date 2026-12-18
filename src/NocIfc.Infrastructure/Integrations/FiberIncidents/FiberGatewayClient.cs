using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.Configuration;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Infrastructure.Integrations.FiberIncidents;

/// <summary>Where the API reaches the fiber gateway, from FIBER_GATEWAY_URL and FIBER_GATEWAY_TOKEN.</summary>
public sealed record FiberGatewayOptions(Uri? BaseUrl, string? Token)
{
    public static FiberGatewayOptions FromConfiguration(IConfiguration configuration) => new(
        Uri.TryCreate(configuration["FIBER_GATEWAY_URL"], UriKind.Absolute, out var url) ? url : null,
        configuration["FIBER_GATEWAY_TOKEN"]);
}

/// <summary>
/// API-side adapter for every fiber SQL Server port. It sends the saved settings to the fiber gateway, which runs
/// the SQL Server queries; this process never connects to the fiber database itself.
/// </summary>
public sealed class FiberGatewayClient(
    HttpClient httpClient,
    FiberGatewayOptions options,
    IFiberNetworkDatabaseSettingsStore settings)
    : IFiberNetworkProvider, ISqlServerReadOnlyMetadataClient, ISqlServerFiberTopologyDiagnosticClient
{
    public const long MaximumResponseBytes = 64 * 1024 * 1024;

    public async Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteAsync(FiberRouteQuery query, CancellationToken cancellationToken)
    {
        var request = new FiberGatewayRouteRequest(await ReadSettingsAsync(cancellationToken), query);
        var (result, error) = await PostAsync<FiberNetworkResult<FiberNetworkRoute>>(FiberGatewayProtocol.RouteTracePath, request, cancellationToken);
        return result ?? FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Unavailable, error!);
    }

    public async Task<FiberNetworkResult<FiberNetworkLayer>> GetLayerAsync(FiberNetworkBounds bounds, CancellationToken cancellationToken)
    {
        var request = new FiberGatewayLayerRequest(await ReadSettingsAsync(cancellationToken), bounds);
        var (result, error) = await PostAsync<FiberNetworkResult<FiberNetworkLayer>>(FiberGatewayProtocol.NetworkLayerPath, request, cancellationToken);
        return result ?? FiberNetworkResult<FiberNetworkLayer>.Failed(FiberNetworkFailure.Unavailable, error!);
    }

    public IReadOnlyList<FiberNetworkLinkStatus> GetLinkStatuses() => [];

    public async Task<SqlServerConnectionTestResult> TestConnectionAsync(
        SqlServerConnectionInfo connection,
        string password,
        CancellationToken cancellationToken)
    {
        var (result, _) = await PostAsync<SqlServerConnectionTestResult>(
            FiberGatewayProtocol.TestConnectionPath, new FiberGatewayConnectionRequest(connection, password), cancellationToken);
        return result ?? new SqlServerConnectionTestResult(SqlServerMetadataStatus.GatewayUnavailable);
    }

    public async Task<SqlServerColumnDiscoveryResult> DiscoverColumnsAsync(
        SqlServerConnectionInfo connection,
        string password,
        string schemaName,
        string tableName,
        CancellationToken cancellationToken)
    {
        var (result, _) = await PostAsync<SqlServerColumnDiscoveryResult>(
            FiberGatewayProtocol.DiscoverColumnsPath,
            new FiberGatewayColumnsRequest(connection, password, schemaName, tableName),
            cancellationToken);
        return result ?? new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.GatewayUnavailable, []);
    }

    public async Task<SqlServerTopologyDiagnosticResult> DiagnoseAsync(
        SqlServerConnectionInfo connection,
        string password,
        FiberNetworkTableDefinition pointTable,
        FiberNetworkTableDefinition cableTable,
        CancellationToken cancellationToken)
    {
        var (result, error) = await PostAsync<SqlServerTopologyDiagnosticResult>(
            FiberGatewayProtocol.TopologyDiagnosticsPath,
            new FiberGatewayTopologyRequest(connection, password, pointTable, cableTable),
            cancellationToken);
        return result ?? new SqlServerTopologyDiagnosticResult(
            SqlServerTopologyDiagnosticStatus.Unavailable, 0, 0, 0, 0, 0, 0, false, [],
            Message: $"The fiber gateway service is unavailable ({error}).");
    }

    private async Task<FiberGatewaySettings> ReadSettingsAsync(CancellationToken cancellationToken)
    {
        var stored = await settings.GetAsync(cancellationToken);
        var password = stored.PasswordConfigured ? await settings.GetPasswordForProviderAsync(cancellationToken) : null;
        return new FiberGatewaySettings(stored.ConnectionJson, stored.TablesJson, password);
    }

    /// <returns>The gateway's result, or null with an error code when the gateway could not answer.</returns>
    private async Task<(T? Result, string? ErrorCode)> PostAsync<T>(string path, object request, CancellationToken cancellationToken)
        where T : class
    {
        if (options.BaseUrl is null || string.IsNullOrEmpty(options.Token))
        {
            return (null, "fiber_gateway_not_configured");
        }
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Post, new Uri(options.BaseUrl, path))
            {
                Content = JsonContent.Create(request, request.GetType(), options: FiberGatewayProtocol.JsonOptions),
            };
            message.Headers.Add(FiberGatewayProtocol.TokenHeader, options.Token);
            using var response = await httpClient.SendAsync(message, cancellationToken);
            if (response.StatusCode is HttpStatusCode.Unauthorized)
            {
                return (null, "fiber_gateway_unauthorized");
            }
            if (!response.IsSuccessStatusCode)
            {
                return (null, "fiber_gateway_unavailable");
            }
            var result = await response.Content.ReadFromJsonAsync<T>(FiberGatewayProtocol.JsonOptions, cancellationToken);
            return result is null ? (null, "fiber_gateway_invalid_response") : (result, null);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (null, "fiber_gateway_timeout");
        }
        catch (HttpRequestException)
        {
            return (null, "fiber_gateway_unavailable");
        }
        catch (System.Text.Json.JsonException)
        {
            return (null, "fiber_gateway_invalid_response");
        }
    }
}
