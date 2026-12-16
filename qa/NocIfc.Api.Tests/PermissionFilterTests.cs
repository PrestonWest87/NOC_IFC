using NocIfc.Tests;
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
using NocIfc.Api.Controllers;
using NocIfc.Api.Middleware;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Domain.Identity;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class PermissionFilterTests
{
    [Fact]
    public async Task MissingPageGrantReturnsStructured403()
    {
        var context = await AuthenticatedContext(TestIdentity.User(8, "operator", "analyst", [], [], []));
        var filter = new AuthorizationFilterContext(
            new ActionContext(context, new RouteData(), new ActionDescriptor()), []);

        new RequirePageAttribute("page.admin").OnAuthorization(filter);

        var result = Assert.IsType<ObjectResult>(filter.Result);
        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        using var body = JsonDocument.Parse(JsonSerializer.Serialize(result.Value));
        var detail = body.RootElement.GetProperty("detail");
        Assert.Equal("permission_denied", detail.GetProperty("code").GetString());
        Assert.Equal("page", detail.GetProperty("scope").GetString());
        Assert.Equal("page.admin", detail.GetProperty("permission").GetString());
        Assert.Equal("Settings & Admin", detail.GetProperty("label").GetString());
    }

    [Fact]
    public async Task MissingActionGrantReturnsStructured403()
    {
        var context = await AuthenticatedContext(TestIdentity.User(8, "operator", "analyst", [], [], []));
        var filter = new AuthorizationFilterContext(
            new ActionContext(context, new RouteData(), new ActionDescriptor()), []);

        new RequireActionAttribute("identity.roles.manage").OnAuthorization(filter);

        var result = Assert.IsType<ObjectResult>(filter.Result);
        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        using var body = JsonDocument.Parse(JsonSerializer.Serialize(result.Value));
        var detail = body.RootElement.GetProperty("detail");
        Assert.Equal("permission_denied", detail.GetProperty("code").GetString());
        Assert.Equal("action", detail.GetProperty("scope").GetString());
        Assert.Equal("identity.roles.manage", detail.GetProperty("permission").GetString());
    }

    [Fact]
    public async Task AuditLogViewRequiresItsDedicatedTabGrantAndAllowsAdministrators()
    {
        var method = typeof(AuditLogController).GetMethod(nameof(AuditLogController.GetPage))!;
        var filters = method.GetCustomAttributes().OfType<IAuthorizationFilter>().ToArray();
        var deniedContext = await AuthenticatedContext(TestIdentity.User(8, "operator", "analyst", ["Settings & Admin"], [], []));
        var denied = new AuthorizationFilterContext(
            new ActionContext(deniedContext, new RouteData(), new ActionDescriptor()), []);
        foreach (var filter in filters) filter.OnAuthorization(denied);

        var result = Assert.IsType<ObjectResult>(denied.Result);
        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        using (var body = JsonDocument.Parse(JsonSerializer.Serialize(result.Value)))
        {
            Assert.Equal("tab.admin.audit-log", body.RootElement.GetProperty("detail").GetProperty("permission").GetString());
        }

        var allowedContext = await AuthenticatedContext(TestIdentity.User(
            9, "auditor", "analyst", ["Settings & Admin"], ["Tab: Settings -> Audit Log"], []));
        var allowed = new AuthorizationFilterContext(
            new ActionContext(allowedContext, new RouteData(), new ActionDescriptor()), []);
        foreach (var filter in filters) filter.OnAuthorization(allowed);
        Assert.Null(allowed.Result);

        var adminContext = await AuthenticatedContext(TestIdentity.User(1, "admin", "administrator", [], [], []));
        var admin = new AuthorizationFilterContext(
            new ActionContext(adminContext, new RouteData(), new ActionDescriptor()), []);
        foreach (var filter in filters) filter.OnAuthorization(admin);
        Assert.Null(admin.Result);
    }

    [Fact]
    public async Task AdministratorOverrideAllowsPageAndActionGrants()
    {
        var context = await AuthenticatedContext(TestIdentity.User(1, "admin", "administrator", [], [], []));
        var filter = new AuthorizationFilterContext(
            new ActionContext(context, new RouteData(), new ActionDescriptor()), []);

        new RequirePageAttribute("page.admin").OnAuthorization(filter);
        new RequireActionAttribute("identity.users.manage").OnAuthorization(filter);

        Assert.Null(filter.Result);
    }

    [Fact]
    public async Task RequireAnyActionAllowsOneGrantAndReportsAllMissingAlternatives()
    {
        const string first = "tab.regional-grid.geospatial";
        const string second = "tab.regional-grid.matrix";
        var allowedContext = await AuthenticatedContext(
            TestIdentity.User(8, "operator", "analyst", [], [second], []));
        var allowedFilter = new AuthorizationFilterContext(
            new ActionContext(allowedContext, new RouteData(), new ActionDescriptor()), []);
        new RequireAnyActionAttribute(first, second).OnAuthorization(allowedFilter);
        Assert.Null(allowedFilter.Result);

        var deniedContext = await AuthenticatedContext(TestIdentity.User(8, "operator", "analyst", [], [], []));
        var deniedFilter = new AuthorizationFilterContext(
            new ActionContext(deniedContext, new RouteData(), new ActionDescriptor()), []);
        new RequireAnyActionAttribute(first, second).OnAuthorization(deniedFilter);

        var result = Assert.IsType<ObjectResult>(deniedFilter.Result);
        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        using var body = JsonDocument.Parse(JsonSerializer.Serialize(result.Value));
        var detail = body.RootElement.GetProperty("detail");
        Assert.Equal("tab", detail.GetProperty("scope").GetString());
        Assert.Equal($"{first} or {second}", detail.GetProperty("permission").GetString());
        Assert.Equal("Missing tab permission: Tab: Regional Grid -> Geospatial Map or Tab: Regional Grid -> Location Matrix", detail.GetProperty("message").GetString());
    }

    [Fact]
    public async Task RequireAnyPageAllowsEitherGrantAndReportsBothWhenDenied()
    {
        const string first = "page.dashboards";
        const string second = "page.reporting";
        var allowedContext = await AuthenticatedContext(
            TestIdentity.User(8, "operator", "analyst", [second], [], []));
        var allowedFilter = new AuthorizationFilterContext(
            new ActionContext(allowedContext, new RouteData(), new ActionDescriptor()), []);
        new RequireAnyPageAttribute(first, second).OnAuthorization(allowedFilter);
        Assert.Null(allowedFilter.Result);

        var deniedContext = await AuthenticatedContext(TestIdentity.User(8, "operator", "analyst", [], [], []));
        var deniedFilter = new AuthorizationFilterContext(
            new ActionContext(deniedContext, new RouteData(), new ActionDescriptor()), []);
        new RequireAnyPageAttribute(first, second).OnAuthorization(deniedFilter);

        var result = Assert.IsType<ObjectResult>(deniedFilter.Result);
        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        using var body = JsonDocument.Parse(JsonSerializer.Serialize(result.Value));
        var detail = body.RootElement.GetProperty("detail");
        Assert.Equal("page", detail.GetProperty("scope").GetString());
        Assert.Equal($"{first} or {second}", detail.GetProperty("permission").GetString());
        Assert.Equal("Missing page permission: Global Dashboards or Reporting & Briefings", detail.GetProperty("message").GetString());
    }

    [Fact]
    public async Task AreaPermissionFilterNamesIdAndLabelInStructured403()
    {
        var context = await AuthenticatedContext(TestIdentity.User(8, "manager", "analyst", [], ["identity.roles.manage"], []));
        var filter = new AuthorizationFilterContext(
            new ActionContext(context, new RouteData(), new ActionDescriptor()), []);

        new RequireActionAttribute("backup.manage").OnAuthorization(filter);

        var result = Assert.IsType<ObjectResult>(filter.Result);
        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        using var body = JsonDocument.Parse(JsonSerializer.Serialize(result.Value));
        var detail = body.RootElement.GetProperty("detail");
        Assert.Equal("action", detail.GetProperty("scope").GetString());
        Assert.Equal("backup.manage", detail.GetProperty("permission").GetString());
        Assert.Equal("Admin: Backup & Restore", detail.GetProperty("label").GetString());
    }

    [Fact]
    public async Task SharedWeatherWarningLayerAllowsEveryMapPageAndDeniesOthers()
    {
        var filters = typeof(MapWeatherAlertsController).GetCustomAttributes(inherit: true)
            .OfType<IAuthorizationFilter>()
            .ToArray();
        var mapPages = new[] { "page.threat-telemetry", "page.regional-grid", "page.aiops-rca", "page.resources", "page.admin" };
        foreach (var page in mapPages)
        {
            var context = await AuthenticatedContext(TestIdentity.User(8, "operator", "analyst", [page], [], []));
            var authorization = new AuthorizationFilterContext(
                new ActionContext(context, new RouteData(), new ActionDescriptor()), []);
            foreach (var filter in filters) filter.OnAuthorization(authorization);
            Assert.Null(authorization.Result);
        }

        var deniedContext = await AuthenticatedContext(TestIdentity.User(8, "operator", "analyst", ["page.shift-logbook"], [], []));
        var denied = new AuthorizationFilterContext(
            new ActionContext(deniedContext, new RouteData(), new ActionDescriptor()), []);
        foreach (var filter in filters) filter.OnAuthorization(denied);
        Assert.Equal(StatusCodes.Status403Forbidden, Assert.IsType<ObjectResult>(denied.Result).StatusCode);
    }

    [Fact]
    public void FiltersRejectLegacyLabelsAndWrongKindsAtStartup()
    {
        Assert.Throws<ArgumentException>(() => new RequireActionAttribute("Action: Manage Roles"));
        Assert.Throws<ArgumentException>(() => new RequirePageAttribute("aiops.alerts.acknowledge"));
        Assert.Throws<ArgumentException>(() => new RequireActionAttribute("page.dashboards"));
    }

    private static async Task<DefaultHttpContext> AuthenticatedContext(AuthenticatedUser user)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/api/v1/user-admin/roles";
        context.Request.Headers["Authorization"] = "Bearer test-token";
        var middleware = new SessionAuthenticationMiddleware(
            _ => Task.CompletedTask,
            NullLogger<SessionAuthenticationMiddleware>.Instance);
        await middleware.InvokeAsync(context, new StubSessionResolver(user));
        return context;
    }

    private sealed class StubSessionResolver(AuthenticatedUser user) : IUserSessionResolver
    {
        public Task<AuthenticatedUser?> ResolveAsync(string token, CancellationToken cancellationToken) =>
            Task.FromResult<AuthenticatedUser?>(user);
    }
}
