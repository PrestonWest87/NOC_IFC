using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Api.Authorization;
using NocIfc.Api.Controllers;
using NocIfc.Api.Middleware;
using NocIfc.Api.Services;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;
using Xunit;

namespace NocIfc.Api.Tests;

// Exercises the real route attributes: area delegation (US2), the Operational Email split (US4),
// and HTTP/WebSocket consistency plus denial logging (US5).
public sealed class RbacAuthorizationTests
{
    private static readonly string[] Areas =
    [
        "email.templates.manage", "settings.facilities.manage", "settings.email-contacts.manage",
        "settings.network-orders.manage", "settings.assets.manage", "settings.rss.manage",
        "resources.settings.manage", "settings.ai-smtp.manage", "settings.auth.manage",
        "backup.manage", "danger-zone.execute",
        "admin.legacy-api",
    ];

    private static readonly Type[] Controllers = typeof(OperationalEmailController).Assembly.GetTypes()
        .Where(type => typeof(ControllerBase).IsAssignableFrom(type) && !type.IsAbstract)
        .ToArray();

    public static TheoryData<string> AreaData() => new(Areas);

    [Theory]
    [MemberData(nameof(AreaData))]
    public async Task EachAreaPermissionUnlocksOnlyItsOwnFormerAdministratorRoutes(string area)
    {
        // Everything except full administrative access and the area permissions, plus this one area.
        var user = User(PermissionCatalog.AllIds.Where(id => id != EffectiveAccess.SystemAdmin && !Areas.Contains(id)).Append(area));
        var routes = Routes().ToArray();
        var own = routes.Where(route => route.Required.Contains(area)).ToArray();
        // Routes another area guards on its own; an area that is only one option of an any-of check (a read shared
        // with a page, such as Resource Allocation records) does not make the route that area's.
        var others = routes.Where(route => !route.Required.Contains(area) && route.Filters.OfType<PermissionFilterAttribute>()
            .Any(filter => RequiredIds(filter).All(Areas.Contains))).ToArray();

        Assert.NotEmpty(own);
        foreach (var route in own)
        {
            Assert.Null(await AuthorizeAsync(user, route.Filters));
        }
        foreach (var route in others)
        {
            var denied = Assert.IsType<ObjectResult>(await AuthorizeAsync(user, route.Filters));
            Assert.Equal(StatusCodes.Status403Forbidden, denied.StatusCode);
            Assert.Contains(Permission(denied), Areas);
        }
    }

    [Fact]
    public void EveryCatalogAreaGuardsAtLeastOneRouteAndNoRouteIsAdministratorOnlyByRoleName()
    {
        var required = Routes().SelectMany(route => route.Required).ToHashSet(StringComparer.Ordinal);
        Assert.All(Areas, area => Assert.Contains(area, required));
        Assert.DoesNotContain(EffectiveAccess.SystemAdmin, required);
    }

    [Fact]
    public async Task AreaModerationIsCatalogDrivenAndElevated()
    {
        var catalog = PermissionCatalog.Value;
        var declared = catalog.GetProperty("areas").EnumerateArray().Select(area => area.GetProperty("id").GetString()!).ToHashSet();
        Assert.NotEmpty(declared);
        foreach (var area in declared)
        {
            var moderator = PermissionCatalog.AdminPermissionFor(area)!;
            Assert.True(PermissionCatalog.ContainsId(moderator));
            Assert.True(PermissionCatalog.IsElevated(moderator));
            Assert.Equal(area, PermissionCatalog.AreaFor(moderator));
        }
        Assert.All(PermissionCatalog.AllIds.Select(PermissionCatalog.AreaFor).OfType<string>(), area => Assert.Contains(area, declared));

        // Role assignment opens for any moderator; everything else on the users screen stays with user administrators.
        var routes = Routes().Where(route => route.Method.DeclaringType == typeof(UserAdminController)).ToArray();
        var moderatorUser = User(["page.admin", "tab.admin.users", "resources.admin"]);
        foreach (var route in routes)
        {
            var allowed = await AuthorizeAsync(moderatorUser, route.Filters) is null;
            var assignment = route.Method.Name is nameof(UserAdminController.ReplaceUserRoles)
                or nameof(UserAdminController.ListUsers) or nameof(UserAdminController.ListAssignableRoles);
            Assert.Equal(assignment, allowed);
        }
    }

    [Fact]
    public async Task RoleDeletionNeedsItsOwnPermissionSeparateFromRoleManagement()
    {
        var delete = Routes().Single(route => route.Method.Name == nameof(UserAdminController.DeleteRole));
        var adminTab = new[] { "page.admin", "tab.admin.users" };

        Assert.Contains("identity.roles.delete", delete.Required);
        Assert.Equal("identity.roles.delete", Permission(await AuthorizeAsync(User(adminTab.Append("identity.roles.manage")), delete.Filters)));
        Assert.Null(await AuthorizeAsync(User(adminTab.Append("identity.roles.delete")), delete.Filters));
        Assert.True(RoleAccessPolicy.IsElevatedRole(new RoleDefinition(1, "deleters", ["identity.roles.delete"], [])));
    }

    [Fact]
    public async Task RegionalOutlookRequiresEitherExecutiveOrHazardTab()
    {
        var route = Routes().Single(route =>
            route.Method.DeclaringType?.FullName == "NocIfc.Api.Controllers.Regional.RegionalController"
            && route.Method.Name == "GetOutlook");
        var executive = User(["page.regional-grid", "tab.regional-grid.executive"]);
        var hazard = User(["page.regional-grid", "tab.regional-grid.hazard"]);
        var geospatialOnly = User(["page.regional-grid", "tab.regional-grid.geospatial"]);

        Assert.Null(await AuthorizeAsync(executive, route.Filters));
        Assert.Null(await AuthorizeAsync(hazard, route.Filters));
        Assert.Equal(StatusCodes.Status403Forbidden,
            Assert.IsType<ObjectResult>(await AuthorizeAsync(geospatialOnly, route.Filters)).StatusCode);
    }

    [Fact]
    public async Task UserWithNoRolesIsDeniedEveryPermissionGuardedRoute()
    {
        var nobody = new AuthenticatedUser(6, "nobody", [], EffectiveAccess.None);
        var guarded = Routes().Where(route => route.Required.Count > 0).ToArray();

        Assert.NotEmpty(guarded);
        foreach (var route in guarded)
        {
            Assert.Equal(StatusCodes.Status403Forbidden, Assert.IsType<ObjectResult>(await AuthorizeAsync(nobody, route.Filters)).StatusCode);
        }
    }

    [Fact]
    public async Task OperationalEmailPageAloneReadsButCannotSendScheduleOrCancel()
    {
        var pageOnly = User(["page.operational-email"]);
        var sender = User(["page.operational-email", "email.operational.send"]);
        var scheduler = User(["page.operational-email", "email.operational.schedule"]);
        var routes = Routes().Where(route => route.Method.DeclaringType == typeof(OperationalEmailController)).ToArray();
        var send = routes.Single(route => route.Method.Name == nameof(OperationalEmailController.Send));
        var schedule = routes.Single(route => route.Method.Name == nameof(OperationalEmailController.Schedule));
        var cancel = routes.Single(route => route.Method.Name == nameof(OperationalEmailController.CancelScheduledEmail));
        var reads = routes.Where(route => route.Method.GetCustomAttribute<HttpGetAttribute>() is not null
                                          && !route.Required.Contains("email.templates.manage")).ToArray();

        Assert.NotEmpty(reads);
        foreach (var read in reads) Assert.Null(await AuthorizeAsync(pageOnly, read.Filters));
        Assert.Equal("email.operational.send", Permission(await AuthorizeAsync(pageOnly, send.Filters)));
        Assert.Equal("email.operational.schedule", Permission(await AuthorizeAsync(pageOnly, schedule.Filters)));
        Assert.Equal("email.operational.schedule", Permission(await AuthorizeAsync(pageOnly, cancel.Filters)));
        Assert.Null(await AuthorizeAsync(sender, send.Filters));
        Assert.NotNull(await AuthorizeAsync(sender, schedule.Filters));
        Assert.Null(await AuthorizeAsync(scheduler, schedule.Filters));
        Assert.Null(await AuthorizeAsync(scheduler, cancel.Filters));
    }

    [Fact]
    public async Task SelectedForecastBriefRequiresExecutiveTabAndReportGeneration()
    {
        var route = Routes().Single(route =>
            route.Method.DeclaringType == typeof(LlmController)
            && route.Method.Name == nameof(LlmController.ForecastDayBrief));

        Assert.Equal("tab.regional-grid.executive", Permission(await AuthorizeAsync(
            User(["page.regional-grid", "reports.generate"]), route.Filters)));
        Assert.Equal("reports.generate", Permission(await AuthorizeAsync(
            User(["page.regional-grid", "tab.regional-grid.executive"]), route.Filters)));
        Assert.Null(await AuthorizeAsync(
            User(["page.regional-grid", "tab.regional-grid.executive", "reports.generate"]), route.Filters));
    }

    [Fact]
    public async Task SelectedForecastSitrepUsesRegionalGridEmailPermission()
    {
        var route = Routes().Single(route =>
            route.Method.DeclaringType == typeof(EmailController)
            && route.Method.Name == nameof(EmailController.SendForecastSitrep));

        Assert.Equal("email.send", Permission(await AuthorizeAsync(
            User(["page.regional-grid"]), route.Filters)));
        Assert.Null(await AuthorizeAsync(
            User(["page.regional-grid", "email.send"]), route.Filters));
    }

    [Fact]
    public async Task DispatchDecisionIsTheSameOverHttpAndTheLiveBoardConnection()
    {
        var command = AiopsWebSocketHub.RequiredCommandAction("RCA_UPDATE")!;
        var httpDispatch = Routes().First(route => route.Required.Contains(command));
        var board = new[] { "page.aiops-rca", "tab.aiops-rca.board" };

        foreach (var user in new[] { User(board), User(board.Append(command)), User(PermissionCatalog.AllIds) })
        {
            var httpAllowed = await AuthorizeAsync(user, httpDispatch.Filters.Where(filter => filter is RequireActionAttribute or RequireAnyActionAttribute)) is null;
            var socketAllowed = AiopsWebSocketHub.HasBoardAccess(user) && user.Access.Has(command);
            Assert.Equal(httpAllowed, socketAllowed);
        }
    }

    [Theory]
    // Article actions open from either the Dashboard Operational tab or the Threat Telemetry RSS tab.
    [InlineData(nameof(ArticleActionsController.TogglePin), "page.dashboards,tab.dashboards.operational,threat.articles.pin", "page.threat-telemetry,tab.threat-telemetry.rss,threat.articles.pin", "page.threat-telemetry,tab.threat-telemetry.rss")]
    [InlineData(nameof(ArticleActionsController.BoostScore), "page.threat-telemetry,tab.threat-telemetry.rss,threat.articles.boost", "page.dashboards,tab.dashboards.operational,threat.articles.boost", "page.threat-telemetry,threat.articles.boost")]
    [InlineData(nameof(ArticleActionsController.GenerateArticleBluf), "page.threat-telemetry,tab.threat-telemetry.rss,ai.functions.trigger", "page.dashboards,tab.dashboards.operational,ai.functions.trigger", "page.dashboards,ai.functions.trigger")]
    // Predictive analytics runs the same analysis as the Active Board.
    [InlineData(nameof(NocIfc.Api.Controllers.AIOps.AiopsRcaReadController.Analyze), "page.aiops-rca,tab.aiops-rca.predictive,aiops.rca.run", "page.aiops-rca,tab.aiops-rca.board,aiops.rca.run", "page.aiops-rca,tab.aiops-rca.correlation,aiops.rca.run")]
    // The library has its own permission; broadcasting does not save or delete.
    [InlineData(nameof(ReportingController.SaveReport), "page.reporting,tab.reporting.builder,reports.library.manage", "page.reporting,tab.reporting.builder,reports.library.manage", "page.reporting,tab.reporting.builder,reports.dispatch")]
    [InlineData(nameof(ReportingController.DeleteSavedReport), "page.reporting,tab.reporting.library,reports.library.manage", "page.reporting,tab.reporting.library,reports.library.manage", "page.reporting,tab.reporting.library,reports.dispatch")]
    // Viewing infrastructure stability does not allow importing it.
    [InlineData(nameof(DashboardController.GenerateInfrastructureBrief), "page.dashboards,tab.dashboards.infrastructure,reports.generate", "page.dashboards,tab.dashboards.infrastructure,reports.generate", "page.dashboards,tab.dashboards.infrastructure")]
    [InlineData(nameof(DashboardController.GetInfrastructureBriefGenerationStatus), "page.dashboards,tab.dashboards.infrastructure", "page.dashboards,tab.dashboards.infrastructure,reports.generate", "page.dashboards")]
    [InlineData(nameof(DashboardController.ImportInfrastructureChanges), "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import", "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import", "page.dashboards,tab.dashboards.infrastructure")]
    [InlineData(nameof(DashboardController.AddInfrastructureMop), "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import", "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import", "page.dashboards,tab.dashboards.infrastructure")]
    [InlineData(nameof(DashboardController.GetInfrastructureMopSuggestions), "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import,page.operational-email", "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import,page.operational-email", "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import")]
    [InlineData(nameof(DashboardController.DeleteInfrastructureMop), "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import", "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import", "page.dashboards,tab.dashboards.infrastructure")]
    [InlineData(nameof(DashboardController.ImportInfrastructureStability), "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import", "page.dashboards,tab.dashboards.infrastructure,reports.infrastructure.import", "page.dashboards,tab.dashboards.infrastructure")]
    // Asset reads follow the tab; imports keep the area permission.
    [InlineData(nameof(AssetInventoryController.ListHardware), "page.admin,tab.admin.assets", "page.admin,tab.admin.assets", "settings.assets.manage")]
    [InlineData(nameof(BackupRestoreController.GetBackups), "page.admin,tab.admin.backup,backup.manage", "page.admin,tab.admin.backup,backup.manage", "page.admin,backup.manage")]
    // The AIOps clear actions belong to Administration, not the AIOps page.
    [InlineData(nameof(NocIfc.Api.Controllers.AIOps.AiopsRcaDangerController.ClearAlerts), "page.admin,tab.admin.danger,aiops.data.clear", "page.admin,tab.admin.danger,aiops.data.clear", "page.aiops-rca,tab.admin.danger,aiops.data.clear")]
    public async Task FollowUpRouteRulesAllowEachListedSetAndDenyTheLast(string method, string allowedA, string allowedB, string denied)
    {
        var route = Routes().Single(route => route.Method.Name == method);
        static AuthenticatedUser For(string permissions) => User(permissions.Split(','));

        Assert.Null(await AuthorizeAsync(For(allowedA), route.Filters));
        Assert.Null(await AuthorizeAsync(For(allowedB), route.Filters));
        Assert.Equal(StatusCodes.Status403Forbidden, Assert.IsType<ObjectResult>(await AuthorizeAsync(For(denied), route.Filters)).StatusCode);
    }

    [Fact]
    public async Task EachHttpDenialWritesOneWarningWithUserPermissionAndRoute()
    {
        var logs = new ListLoggerProvider();
        var services = new ServiceCollection().AddLogging(builder => builder.AddProvider(logs)).BuildServiceProvider();
        var context = await AuthenticatedContext(User(["page.admin"]));
        context.RequestServices = services;
        context.Request.Method = "POST";
        context.Request.Path = "/api/v1/admin/backups";
        var filter = new AuthorizationFilterContext(new ActionContext(context, new RouteData(), new ActionDescriptor()), []);

        new RequireActionAttribute("backup.manage").OnAuthorization(filter);

        var entry = Assert.Single(logs.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains("backup.manage", entry.Message);
        Assert.Contains("operator", entry.Message);
        Assert.Contains("POST /api/v1/admin/backups", entry.Message);
    }

    private sealed record Route(MethodInfo Method, IReadOnlyList<IAuthorizationFilter> Filters, IReadOnlyList<string> Required);

    private static IEnumerable<Route> Routes()
    {
        foreach (var controller in Controllers)
        {
            var classFilters = controller.GetCustomAttributes(inherit: true).OfType<IAuthorizationFilter>().ToArray();
            foreach (var method in controller.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
            {
                if (!method.GetCustomAttributes().Any(attribute => attribute is Microsoft.AspNetCore.Mvc.Routing.HttpMethodAttribute)) continue;
                var filters = classFilters.Concat(method.GetCustomAttributes(inherit: true).OfType<IAuthorizationFilter>()).ToArray();
                yield return new Route(method, filters, filters.OfType<PermissionFilterAttribute>().SelectMany(RequiredIds).ToArray());
            }
        }
    }

    private static IEnumerable<string> RequiredIds(PermissionFilterAttribute filter) =>
        (string[])typeof(PermissionFilterAttribute).GetField("_permissions", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(filter)!;

    private static async Task<IActionResult?> AuthorizeAsync(AuthenticatedUser user, IEnumerable<IAuthorizationFilter> filters)
    {
        var context = await AuthenticatedContext(user);
        var filterContext = new AuthorizationFilterContext(new ActionContext(context, new RouteData(), new ActionDescriptor()), []);
        foreach (var filter in filters)
        {
            filter.OnAuthorization(filterContext);
            if (filterContext.Result is not null) break;
        }
        return filterContext.Result;
    }

    private static string? Permission(IActionResult? result)
    {
        var body = JsonSerializer.SerializeToElement(Assert.IsType<ObjectResult>(result).Value);
        return body.GetProperty("detail").GetProperty("permission").GetString();
    }

    private static AuthenticatedUser User(IEnumerable<string> permissions) =>
        new(5, "operator", ["custom"], new EffectiveAccess(permissions, ["NOC"]));

    private static async Task<DefaultHttpContext> AuthenticatedContext(AuthenticatedUser user)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/api/v1/test";
        context.Request.Headers["Authorization"] = "Bearer test-token";
        await new SessionAuthenticationMiddleware(_ => Task.CompletedTask, NullLogger<SessionAuthenticationMiddleware>.Instance)
            .InvokeAsync(context, new StubSessionResolver(user));
        return context;
    }

    private sealed class StubSessionResolver(AuthenticatedUser user) : IUserSessionResolver
    {
        public Task<AuthenticatedUser?> ResolveAsync(string token, CancellationToken cancellationToken) =>
            Task.FromResult<AuthenticatedUser?>(user);
    }

    private sealed class ListLoggerProvider : ILoggerProvider
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public ILogger CreateLogger(string categoryName) => new ListLogger(this);

        public void Dispose()
        {
        }

        private sealed class ListLogger(ListLoggerProvider owner) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                owner.Entries.Add((logLevel, formatter(state, exception)));
        }
    }
}
