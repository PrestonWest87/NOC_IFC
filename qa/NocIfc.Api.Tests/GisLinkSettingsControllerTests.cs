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
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Identity;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class GisLinkSettingsControllerTests
{
    [Fact]
    public async Task GisLinkReadsRequireSettingsPageAndTabWhileWritesAlsoRequireTheSettingsAction()
    {
        var getFilters = FiltersFor(nameof(ApplicationSettingsController.GetGisLinks));
        var putFilters = FiltersFor(nameof(ApplicationSettingsController.UpdateGisLinks));

        var missingTab = await RunFiltersAsync(
            getFilters,
            new AuthenticatedUser(8, "viewer", "analyst", ["Settings & Admin"], [], []));
        Assert.Equal(StatusCodes.Status403Forbidden, Assert.IsType<ObjectResult>(missingTab).StatusCode);

        var missingPage = await RunFiltersAsync(
            getFilters,
            new AuthenticatedUser(8, "viewer", "analyst", [], ["Tab: Settings -> Application Settings"], []));
        Assert.Equal(StatusCodes.Status403Forbidden, Assert.IsType<ObjectResult>(missingPage).StatusCode);

        var settingsViewer = new AuthenticatedUser(
            8, "viewer", "analyst", ["Settings & Admin"], ["Tab: Settings -> Application Settings"], []);
        Assert.Null(await RunFiltersAsync(getFilters, settingsViewer));
        Assert.Equal(StatusCodes.Status403Forbidden,
            Assert.IsType<ObjectResult>(await RunFiltersAsync(putFilters, settingsViewer)).StatusCode);

        var settingsManager = settingsViewer with
        {
            AllowedActions = ["Tab: Settings -> Application Settings", "Action: Manage Application Settings"],
        };
        Assert.Null(await RunFiltersAsync(putFilters, settingsManager));
    }

    [Fact]
    public async Task AuthorizedReadReturnsSanitizedSettingsWithoutReadingTheCredential()
    {
        var store = new StubSettingsStore
        {
            GisSettings = new GisLinkSettingsStorage("[]", true),
            CredentialJson = "{\"password\":\"private-secret\"}",
        };
        var controller = await CreateControllerAsync(store, SettingsViewer());

        var result = Assert.IsType<OkObjectResult>(await controller.GetGisLinks(CancellationToken.None));
        var response = Assert.IsType<GisLinkSettingsResponse>(result.Value);
        Assert.True(response.SharedCredentialConfigured);
        Assert.Empty(response.Links);
        Assert.Equal(0, store.CredentialReads);
        Assert.DoesNotContain("private-secret", JsonSerializer.Serialize(response), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AuthorizedWritePassesActorAndWriteOnlyCredentialWithoutAnyProviderRequest()
    {
        var store = new StubSettingsStore();
        var controller = await CreateControllerAsync(store, SettingsManager());
        using var schema = JsonDocument.Parse(
            """{"sourceWkid":26915,"fields":{"featureId":"GlobalID","displayName":"stationID","pointKind":"Subtype"},"pointKindValues":{"fixture":"SPLICE_POINT"}}""");
        var request = new GisLinksUpdateRequest
        {
            Links =
            [
                new GisLinkDefinitionRequest
                {
                    Id = "splice",
                    Name = "Splice points",
                    EndpointUrl = "https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3",
                    SchemaJson = schema.RootElement.Clone(),
                },
            ],
        };

        var result = Assert.IsType<OkObjectResult>(await controller.UpdateGisLinks(request, CancellationToken.None));

        Assert.Equal("updated", result.Value!.GetType().GetProperty("status")!.GetValue(result.Value));
        Assert.Equal(9, store.ActorUserId);
        Assert.Equal("settings-manager", store.UpdatedBy);
        Assert.False(store.CredentialProvided);
        Assert.Equal(0, store.OutboundRequests);
    }

    private static async Task<ApplicationSettingsController> CreateControllerAsync(
        IOperationalIntegrationSettingsStore store,
        AuthenticatedUser user)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/api/v1/application-settings/gis-links";
        context.Request.Headers["Authorization"] = "Bearer test-token";
        var middleware = new SessionAuthenticationMiddleware(
            _ => Task.CompletedTask,
            NullLogger<SessionAuthenticationMiddleware>.Instance);
        await middleware.InvokeAsync(context, new StubSessionResolver(user));
        var commands = new GisLinkSettingsCommands(store, new StubStatusStore());
        var controller = new ApplicationSettingsController(null!, null!, null!, commands, null!);
        controller.ControllerContext = new ControllerContext { HttpContext = context };
        return controller;
    }

    private static async Task<IActionResult?> RunFiltersAsync(
        IEnumerable<IAuthorizationFilter> filters,
        AuthenticatedUser user)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/api/v1/application-settings/gis-links";
        context.Request.Headers["Authorization"] = "Bearer test-token";
        var middleware = new SessionAuthenticationMiddleware(
            _ => Task.CompletedTask,
            NullLogger<SessionAuthenticationMiddleware>.Instance);
        await middleware.InvokeAsync(context, new StubSessionResolver(user));
        var authorization = new AuthorizationFilterContext(
            new ActionContext(context, new RouteData(), new ActionDescriptor()), []);
        foreach (var filter in filters)
        {
            filter.OnAuthorization(authorization);
        }
        return authorization.Result;
    }

    private static IAuthorizationFilter[] FiltersFor(string methodName) =>
        typeof(ApplicationSettingsController).GetCustomAttributes(inherit: true)
            .Concat(typeof(ApplicationSettingsController).GetMethod(methodName)!.GetCustomAttributes(inherit: true))
            .OfType<IAuthorizationFilter>()
            .ToArray();

    private static AuthenticatedUser SettingsViewer() => new(
        8, "viewer", "analyst", ["Settings & Admin"], ["Tab: Settings -> Application Settings"], []);

    private static AuthenticatedUser SettingsManager() => new(
        9,
        "settings-manager",
        "analyst",
        ["Settings & Admin"],
        ["Tab: Settings -> Application Settings", "Action: Manage Application Settings"],
        []);

    private sealed class StubSessionResolver(AuthenticatedUser user) : IUserSessionResolver
    {
        public Task<AuthenticatedUser?> ResolveAsync(string token, CancellationToken cancellationToken) =>
            Task.FromResult<AuthenticatedUser?>(user);
    }

    private sealed class StubStatusStore : IGisLinkStatusStore
    {
        public IReadOnlyList<FiberNetworkLinkStatus> GetStatuses(IEnumerable<string> linkIds) =>
            linkIds.Select(id => new FiberNetworkLinkStatus(id, GisLinkStatus.NotVerified, null, null, null, null)).ToArray();
        public void SetStatus(FiberNetworkLinkStatus status) { }
        public void Reset(string linkId) { }
    }

    private sealed class StubSettingsStore : IOperationalIntegrationSettingsStore
    {
        public GisLinkSettingsStorage GisSettings { get; set; } = new(null, false);
        public string? CredentialJson { get; set; }
        public int CredentialReads { get; private set; }
        public int OutboundRequests { get; private set; }
        public int ActorUserId { get; private set; }
        public string? UpdatedBy { get; private set; }
        public bool CredentialProvided { get; private set; }

        public Task<OperationalIntegrationSettings> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new OperationalIntegrationSettings("", "", "", "", "", "", false, true, "", 15, 500, "", "", "", new Dictionary<string, string>()));

        public Task<ElasticClientSettings> GetElasticClientSettingsAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new ElasticClientSettings("", "", true, "", 15, 500));

        public Task SaveAsync(OperationalIntegrationSettingsUpdate update, int actorUserId, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<GisLinkSettingsStorage> GetGisLinkSettingsAsync(CancellationToken cancellationToken) =>
            Task.FromResult(GisSettings);

        public Task<string?> GetGisCredentialJsonAsync(CancellationToken cancellationToken)
        {
            CredentialReads++;
            return Task.FromResult(CredentialJson);
        }

        public Task SaveGisLinkSettingsAsync(string linksJson, string? credentialJson, bool credentialProvided, string updatedBy, int actorUserId, CancellationToken cancellationToken)
        {
            GisSettings = new GisLinkSettingsStorage(linksJson, credentialProvided ? credentialJson is not null : GisSettings.SharedCredentialConfigured);
            if (credentialProvided) CredentialJson = credentialJson;
            CredentialProvided = credentialProvided;
            ActorUserId = actorUserId;
            UpdatedBy = updatedBy;
            return Task.CompletedTask;
        }
    }
}
