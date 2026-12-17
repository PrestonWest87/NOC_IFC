using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.FiberGateway.SqlServer;

namespace NocIfc.FiberGateway;

/// <summary>
/// Fiber gateway host: the only process that opens connections to the fiber SQL Server. It has no database or data
/// volume; the API sends the saved settings with each request and authenticates with the shared FIBER_GATEWAY_TOKEN.
/// </summary>
public static class FiberGatewayApp
{
    private const long MaximumRequestBytes = 1_048_576;

    /// <param name="configureServices">Tests replace the SQL Server implementations here.</param>
    public static WebApplication Create(string[] args, Action<IServiceCollection>? configureServices = null)
    {
        var builder = WebApplication.CreateBuilder(args);
        builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = MaximumRequestBytes);
        builder.Services.AddSingleton<Func<IFiberNetworkDatabaseSettingsStore, IFiberNetworkProvider>>(
            store => new SqlServerFiberNetworkProvider(store));
        builder.Services.AddSingleton<ISqlServerReadOnlyMetadataClient, SqlServerReadOnlyMetadataClient>();
        builder.Services.AddSingleton<ISqlServerFiberTopologyDiagnosticClient, SqlServerFiberTopologyDiagnosticClient>();
        builder.Services.AddHostedService<NetworkWatchdog>();
        configureServices?.Invoke(builder.Services);

        var app = builder.Build();
        var tokenHash = HashToken(app.Configuration["FIBER_GATEWAY_TOKEN"]);
        if (tokenHash is null)
        {
            app.Logger.LogWarning("FIBER_GATEWAY_TOKEN is not set; every fiber request is refused.");
        }

        app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
        var api = app.MapGroup("").AddEndpointFilter(async (context, next) =>
        {
            var supplied = HashToken(context.HttpContext.Request.Headers[FiberGatewayProtocol.TokenHeader].ToString());
            if (tokenHash is null)
            {
                return Results.Json(new { detail = "Fiber gateway token is not configured." }, statusCode: StatusCodes.Status503ServiceUnavailable);
            }
            return supplied is not null && CryptographicOperations.FixedTimeEquals(tokenHash, supplied)
                ? await next(context)
                : Results.Json(new { detail = "Invalid fiber gateway token." }, statusCode: StatusCodes.Status401Unauthorized);
        });

        api.MapPost(FiberGatewayProtocol.RouteTracePath, (
            FiberGatewayRouteRequest request,
            Func<IFiberNetworkDatabaseSettingsStore, IFiberNetworkProvider> providers,
            CancellationToken cancellationToken) =>
            providers(new RequestSettingsStore(request.Settings)).TraceRouteAsync(request.Query, cancellationToken));
        api.MapPost(FiberGatewayProtocol.NetworkLayerPath, (
            FiberGatewayLayerRequest request,
            Func<IFiberNetworkDatabaseSettingsStore, IFiberNetworkProvider> providers,
            CancellationToken cancellationToken) =>
            providers(new RequestSettingsStore(request.Settings)).GetLayerAsync(request.Bounds, cancellationToken));
        api.MapPost(FiberGatewayProtocol.TestConnectionPath, (
            FiberGatewayConnectionRequest request,
            ISqlServerReadOnlyMetadataClient sqlServer,
            CancellationToken cancellationToken) =>
            sqlServer.TestConnectionAsync(request.Connection, request.Password, cancellationToken));
        api.MapPost(FiberGatewayProtocol.DiscoverColumnsPath, (
            FiberGatewayColumnsRequest request,
            ISqlServerReadOnlyMetadataClient sqlServer,
            CancellationToken cancellationToken) =>
            sqlServer.DiscoverColumnsAsync(request.Connection, request.Password, request.SchemaName, request.TableName, cancellationToken));
        api.MapPost(FiberGatewayProtocol.TopologyDiagnosticsPath, (
            FiberGatewayTopologyRequest request,
            ISqlServerFiberTopologyDiagnosticClient topology,
            CancellationToken cancellationToken) =>
            topology.DiagnoseAsync(request.Connection, request.Password, request.PointTable, request.CableTable, cancellationToken));
        return app;
    }

    /// <summary>
    /// In Compose the gateway shares the API container's network namespace. When the API container restarts, the
    /// gateway is left in the old namespace with only loopback, unreachable. Exiting lets the restart policy start it
    /// again inside the API's new namespace.
    /// </summary>
    private sealed class NetworkWatchdog(IHostApplicationLifetime lifetime, ILogger<NetworkWatchdog> logger) : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                // Kernels may add tunnel devices (gre0, sit0, ...) to every namespace; they stay down, so require "up".
                if (NetworkInterface.GetAllNetworkInterfaces().Any(nic =>
                        nic.NetworkInterfaceType != NetworkInterfaceType.Loopback && nic.OperationalStatus == OperationalStatus.Up))
                {
                    continue;
                }
                logger.LogCritical("No network interface is up (the API container restarted); exiting to rejoin its network.");
                Environment.ExitCode = 1;
                lifetime.StopApplication();
                return;
            }
        }
    }

    private static byte[]? HashToken(string? token) =>
        string.IsNullOrEmpty(token) ? null : SHA256.HashData(Encoding.UTF8.GetBytes(token));

    /// <summary>Read-only view of the settings carried by one request, for the unchanged SQL Server provider.</summary>
    private sealed class RequestSettingsStore(FiberGatewaySettings settings) : IFiberNetworkDatabaseSettingsStore
    {
        public Task<FiberNetworkDatabaseSettingsStorage> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new FiberNetworkDatabaseSettingsStorage(
                settings.ConnectionJson, settings.TablesJson, !string.IsNullOrEmpty(settings.Password)));

        public Task<string?> GetPasswordForProviderAsync(CancellationToken cancellationToken) =>
            Task.FromResult(settings.Password);

        public Task SaveConnectionAsync(string connectionJson, string? password, bool clearPassword, string updatedBy, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotSupportedException("The fiber gateway does not store settings.");

        public Task SaveTablesAsync(string tablesJson, string updatedBy, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotSupportedException("The fiber gateway does not store settings.");
    }
}
