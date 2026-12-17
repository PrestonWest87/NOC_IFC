using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Api.Controllers;
using NocIfc.Api.Middleware;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Identity;
using NocIfc.Tests;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class FiberNetworkDatabaseControllerTests
{
    [Theory]
    [InlineData(SqlServerMetadataStatus.CertificateValidationFailed, "TLS_CERTIFICATE_FAILED")]
    [InlineData(SqlServerMetadataStatus.ConnectionTimedOut, "CONNECTION_TIMED_OUT")]
    [InlineData(SqlServerMetadataStatus.ServerUnreachable, "SERVER_UNREACHABLE")]
    public void ConnectionFailureResponsesExposeActionableStatusAndProviderCode(
        SqlServerMetadataStatus status,
        string expectedStatus)
    {
        var response = SqlServerConnectionTestResponse.From(new SqlServerConnectionTestResult(status, 53));

        Assert.Equal(expectedStatus, response.Status);
        Assert.Equal(53, response.ProviderErrorNumber);
    }

    [Fact]
    public async Task TopologyDiagnosticRequiresDangerZonePermission()
    {
        var viewer = TestIdentity.User(10, "viewer", "analyst", [], [], []);
        var operatorUser = TestIdentity.Admin(11, "operator");

        var denied = await RunFiltersAsync(
            typeof(DangerZoneController),
            nameof(DangerZoneController.DiagnoseFiberNetworkTopology),
            viewer);
        var allowed = await RunFiltersAsync(
            typeof(DangerZoneController),
            nameof(DangerZoneController.DiagnoseFiberNetworkTopology),
            operatorUser);

        Assert.Equal(StatusCodes.Status403Forbidden, Assert.IsType<ObjectResult>(denied).StatusCode);
        Assert.Null(allowed);
    }

    [Fact]
    public async Task ReadOnlyMetadataAndConnectionActionsRequireApplicationSettingsManage()
    {
        var viewer = SettingsViewer();
        Assert.Null(await RunFiltersAsync(nameof(ApplicationSettingsController.GetFiberNetworkDatabase), viewer));

        foreach (var method in new[]
                 {
                     nameof(ApplicationSettingsController.UpdateFiberNetworkDatabaseConnection),
                     nameof(ApplicationSettingsController.TestFiberNetworkDatabaseConnection),
                     nameof(ApplicationSettingsController.DiscoverFiberNetworkDatabaseColumns),
                     nameof(ApplicationSettingsController.UpdateFiberNetworkDatabaseTables),
                 })
        {
            var denied = await RunFiltersAsync(method, viewer);
            Assert.Equal(StatusCodes.Status403Forbidden, Assert.IsType<ObjectResult>(denied).StatusCode);
            Assert.Null(await RunFiltersAsync(method, SettingsManager()));
        }
    }

    [Fact]
    public async Task SettingsReadsNeverReturnTheSqlPasswordAndColumnDiscoveryUsesOnlyTheTableMetadataProvider()
    {
        var store = new StubSettingsStore
        {
            ConnectionJson = JsonSerializer.Serialize(new SqlServerConnectionInfo(
                "sql01.example.internal", "10.20.30.40", "FIBER", null, null, "ifc_reader")),
            TablesJson = "[]",
            Password = "private-password",
        };
        var provider = new StubSqlServerMetadataClient();
        var controller = await CreateControllerAsync(store, provider, SettingsManager());

        var getResult = Assert.IsType<OkObjectResult>(await controller.GetFiberNetworkDatabase(CancellationToken.None));
        var settings = Assert.IsType<FiberNetworkDatabaseSettingsResponse>(getResult.Value);
        Assert.True(settings.PasswordConfigured);
        Assert.True(settings.Connection!.RequireTls); // stored without a choice means TLS required
        Assert.DoesNotContain("private-password", JsonSerializer.Serialize(settings), StringComparison.Ordinal);

        var discoverResult = Assert.IsType<OkObjectResult>(await controller.DiscoverFiberNetworkDatabaseColumns(
            new FiberNetworkTableNameRequest { SchemaName = "fiber", TableName = "Cable Span" },
            CancellationToken.None));
        var columns = Assert.IsType<SqlServerColumnDiscoveryResponse>(discoverResult.Value);
        Assert.Equal("AVAILABLE", columns.Status);
        Assert.Contains(columns.Columns, column => column.Name == "SpanID");
        Assert.Equal("fiber", provider.SchemaName);
        Assert.Equal("Cable Span", provider.TableName);
        Assert.Equal("private-password", provider.PasswordUsed);
    }

    [Fact]
    public async Task ConnectionUpdatePersistsTheOptionalTlsChoice()
    {
        var store = new StubSettingsStore();
        var controller = await CreateControllerAsync(store, new StubSqlServerMetadataClient(), SettingsManager());

        var result = await controller.UpdateFiberNetworkDatabaseConnection(
            new FiberNetworkDatabaseConnectionRequest
            {
                ServerName = "sql01.example.internal",
                IpAddress = "10.20.30.40",
                InstanceName = "FIBER",
                Username = "ifc_reader",
                Password = "private-password",
                RequireTls = false,
            },
            CancellationToken.None);

        Assert.IsType<OkObjectResult>(result);
        var persisted = JsonSerializer.Deserialize<SqlServerConnectionInfo>(store.ConnectionJson!);
        Assert.False(persisted!.RequireTls);
        // Reading it back must show the saved choice, or the settings checkbox re-ticks itself.
        var reread = Assert.IsType<FiberNetworkDatabaseSettingsResponse>(
            Assert.IsType<OkObjectResult>(await controller.GetFiberNetworkDatabase(CancellationToken.None)).Value);
        Assert.False(reread.Connection!.RequireTls);
    }

    private static async Task<ApplicationSettingsController> CreateControllerAsync(
        IFiberNetworkDatabaseSettingsStore store,
        ISqlServerReadOnlyMetadataClient provider,
        AuthenticatedUser user)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/api/v1/application-settings/fiber-network-database";
        context.Request.Headers["Authorization"] = "Bearer test-token";
        var middleware = new SessionAuthenticationMiddleware(_ => Task.CompletedTask,
            NullLogger<SessionAuthenticationMiddleware>.Instance);
        await middleware.InvokeAsync(context, new StubSessionResolver(user));
        var database = new FiberNetworkDatabaseSettingsCommands(store, provider);
        var controller = new ApplicationSettingsController(null!, null!, null!, database, null!);
        controller.ControllerContext = new ControllerContext { HttpContext = context };
        return controller;
    }

    private static Task<IActionResult?> RunFiltersAsync(string methodName, AuthenticatedUser user) =>
        RunFiltersAsync(typeof(ApplicationSettingsController), methodName, user);

    private static async Task<IActionResult?> RunFiltersAsync(Type controllerType, string methodName, AuthenticatedUser user)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/api/v1/application-settings/fiber-network-database";
        context.Request.Headers["Authorization"] = "Bearer test-token";
        var middleware = new SessionAuthenticationMiddleware(_ => Task.CompletedTask,
            NullLogger<SessionAuthenticationMiddleware>.Instance);
        await middleware.InvokeAsync(context, new StubSessionResolver(user));
        var authorization = new AuthorizationFilterContext(new ActionContext(context, new RouteData(), new ActionDescriptor()), []);
        var filters = controllerType.GetCustomAttributes(inherit: true)
            .Concat(controllerType.GetMethod(methodName)!.GetCustomAttributes(inherit: true))
            .OfType<IAuthorizationFilter>();
        foreach (var filter in filters) filter.OnAuthorization(authorization);
        return authorization.Result;
    }

    private static AuthenticatedUser SettingsViewer() => TestIdentity.User(
        8, "viewer", "analyst", ["page.admin"], ["tab.admin.application"], []);

    private static AuthenticatedUser SettingsManager() => TestIdentity.User(
        9, "settings-manager", "analyst", ["page.admin"], ["tab.admin.application", "settings.application.manage"], []);

    private sealed class StubSessionResolver(AuthenticatedUser user) : IUserSessionResolver
    {
        public Task<AuthenticatedUser?> ResolveAsync(string token, CancellationToken cancellationToken) =>
            Task.FromResult<AuthenticatedUser?>(user);
    }

    private sealed class StubSettingsStore : IFiberNetworkDatabaseSettingsStore
    {
        public string? ConnectionJson { get; set; }
        public string? TablesJson { get; set; }
        public string? Password { get; set; }

        public Task<FiberNetworkDatabaseSettingsStorage> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new FiberNetworkDatabaseSettingsStorage(ConnectionJson, TablesJson, Password is not null));

        public Task<string?> GetPasswordForProviderAsync(CancellationToken cancellationToken) => Task.FromResult(Password);
        public Task SaveConnectionAsync(string connectionJson, string? password, bool clearPassword, string updatedBy, int actorUserId, CancellationToken cancellationToken)
        {
            ConnectionJson = connectionJson;
            if (clearPassword) Password = null;
            else if (password is not null) Password = password;
            return Task.CompletedTask;
        }
        public Task SaveTablesAsync(string tablesJson, string updatedBy, int actorUserId, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubSqlServerMetadataClient : ISqlServerReadOnlyMetadataClient
    {
        public string? PasswordUsed { get; private set; }
        public string? SchemaName { get; private set; }
        public string? TableName { get; private set; }

        public Task<SqlServerConnectionTestResult> TestConnectionAsync(SqlServerConnectionInfo connection, string password, CancellationToken cancellationToken)
        {
            PasswordUsed = password;
            return Task.FromResult(new SqlServerConnectionTestResult(SqlServerMetadataStatus.Available));
        }

        public Task<SqlServerColumnDiscoveryResult> DiscoverColumnsAsync(
            SqlServerConnectionInfo connection,
            string password,
            string schemaName,
            string tableName,
            CancellationToken cancellationToken)
        {
            PasswordUsed = password;
            SchemaName = schemaName;
            TableName = tableName;
            return Task.FromResult(new SqlServerColumnDiscoveryResult(
                SqlServerMetadataStatus.Available,
                [new SqlServerColumnMetadata("SpanID", "nvarchar", false, 1, 128, null, null)]));
        }
    }
}
