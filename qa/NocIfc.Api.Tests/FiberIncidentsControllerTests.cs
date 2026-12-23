using System.Reflection;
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
using NocIfc.Api.Services;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Settings;
using NocIfc.Tests;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class FiberIncidentsControllerTests
{
    [Fact]
    public async Task PageReadsAndCreateActionArePermissionProtected()
    {
        var getFilters = FiltersFor(nameof(FiberIncidentsController.Get));
        var createFilters = FiltersFor(nameof(FiberIncidentsController.Create));
        var contactsFilters = FiltersFor(nameof(FiberIncidentsController.GetEmailContacts));
        var manageFilters = FiltersFor(nameof(FiberIncidentsController.AssignCrewGroup));
        var pageViewer = PageViewer();

        Assert.Equal(StatusCodes.Status403Forbidden,
            Assert.IsType<ObjectResult>(await RunFiltersAsync(createFilters, pageViewer)).StatusCode);
        Assert.Equal(StatusCodes.Status403Forbidden,
            Assert.IsType<ObjectResult>(await RunFiltersAsync(contactsFilters, pageViewer)).StatusCode);
        Assert.Equal(StatusCodes.Status403Forbidden,
            Assert.IsType<ObjectResult>(await RunFiltersAsync(manageFilters, pageViewer)).StatusCode);
        Assert.Null(await RunFiltersAsync(getFilters, pageViewer));

        var creator = Creator();
        Assert.Null(await RunFiltersAsync(createFilters, creator));

        var noPage = TestIdentity.User(1, "viewer", "analyst", [], ["fiber.incidents.create"], []);
        Assert.Equal(StatusCodes.Status403Forbidden,
            Assert.IsType<ObjectResult>(await RunFiltersAsync(createFilters, noPage)).StatusCode);

        var manager = PageViewer("fiber.incidents.manage");
        Assert.Null(await RunFiltersAsync(manageFilters, manager));
    }

    [Fact]
    public async Task ConfirmedInvalidRouteReturns422WithoutCreatingIncident()
    {
        var provider = new StubNetworkProvider
        {
            TraceResult = FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.InvalidRoute, "invalid_route"),
        };
        var store = new StubIncidentStore();
        var controller = await CreateControllerAsync(Creator(), provider: provider, incidents: store);

        var result = await controller.Create(ValidRequest(), CancellationToken.None);

        Assert.IsType<UnprocessableEntityObjectResult>(result);
        Assert.Equal(0, store.CreateCount);
    }

    [Fact]
    public async Task RoutePreviewExplainsAnInvalidRouteAndRequiresBothEndpointsWithoutWriting()
    {
        var provider = new StubNetworkProvider
        {
            TraceResult = FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Ambiguous, "fiber_route_multiple_paths"),
        };
        var store = new StubIncidentStore();
        var controller = await CreateControllerAsync(Creator(), provider: provider, incidents: store);

        var preview = Assert.IsType<OkObjectResult>(await controller.PreviewRoute("SPL-100", "SPL-220", CancellationToken.None));
        var json = System.Text.Json.JsonSerializer.Serialize(preview.Value);
        Assert.Contains("\"status\":\"INVALID\"", json);
        Assert.Contains("within 10%", json);
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.PreviewRoute("SPL-100", null, CancellationToken.None));
        Assert.Equal(1, provider.TraceCalls);
        Assert.Equal(0, store.CreateCount);
    }

    [Fact]
    public async Task CreateRequiresAnExplicitTimestampOffsetBeforeQueryingGis()
    {
        var provider = new StubNetworkProvider();
        var store = new StubIncidentStore();
        var controller = await CreateControllerAsync(Creator(), provider: provider, incidents: store);

        var result = await controller.Create(ValidRequest("2026-12-15T08:00:00"), CancellationToken.None);

        Assert.IsType<UnprocessableEntityObjectResult>(result);
        Assert.Equal(0, provider.TraceCalls);
        Assert.Equal(0, store.CreateCount);
    }

    [Fact]
    public async Task UnavailableGisCreatesPendingIncidentAndReturnsCreatedResponse()
    {
        var provider = new StubNetworkProvider
        {
            TraceResult = FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Unavailable, "fiber_network_unavailable"),
        };
        var store = new StubIncidentStore();
        var controller = await CreateControllerAsync(Creator(), provider: provider, incidents: store);

        var result = Assert.IsType<ObjectResult>(await controller.Create(ValidRequest(), CancellationToken.None));

        Assert.Equal(StatusCodes.Status201Created, result.StatusCode);
        Assert.Equal(1, store.CreateCount);
        Assert.Equal(9, store.Actor!.Id);
        Assert.Equal("PENDING", store.CreatedIncident!.RouteState);
        Assert.Equal("PENDING", store.CreatedRoute!.RouteState);
        Assert.Equal("2026-12-15 14:00:00Z", store.CreatedIncident.StartedAtUtc.ToString("yyyy-MM-dd HH:mm:ss'Z'"));
    }

    [Fact]
    public async Task EmailContactsAreFilteredToSelectedCircuitCompaniesAndRejectMalformedIds()
    {
        var directories = new StubDirectoryStore
        {
            NetworkOrders =
            [
                new NetworkOrderCircuitEntry(1, "A", "B", "NO-1", "Company A", [], 0),
                new NetworkOrderCircuitEntry(2, "C", "D", "NO-2", "Company B", [], 1),
            ],
            FiberContacts =
            [
                new FiberEmailContactEntry(1, "Contact A", "Company A", "a@example.com", null, 0),
                new FiberEmailContactEntry(2, "Contact B", "Company B", "b@example.com", null, 1),
            ],
        };
        var controller = await CreateControllerAsync(Creator("fiber.incidents.communications.send"), directories: directories);

        var result = Assert.IsType<OkObjectResult>(await controller.GetEmailContacts("1", CancellationToken.None));
        var contacts = Assert.IsAssignableFrom<IReadOnlyList<FiberEmailContactEntry>>(result.Value);
        Assert.Equal(["a@example.com"], contacts.Select(contact => contact.Email).ToArray());

        Assert.IsType<UnprocessableEntityObjectResult>(await controller.GetEmailContacts("1,,2", CancellationToken.None));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.GetEmailContacts("1,1", CancellationToken.None));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.GetEmailContacts("99", CancellationToken.None));
    }

    [Fact]
    public async Task PageReadsReturnIncidentDetailAndNetworkOrderReferenceData()
    {
        var directories = new StubDirectoryStore
        {
            NetworkOrders = [new NetworkOrderCircuitEntry(1, "A", "B", "NO-1", "Company A", [], 0)],
        };
        var incidents = new StubIncidentStore { ExistingDetail = SampleDetail() };
        var controller = await CreateControllerAsync(PageViewer(), incidents: incidents, directories: directories);

        var detail = Assert.IsType<OkObjectResult>(await controller.Get(7, CancellationToken.None));
        Assert.Equal(7, Assert.IsType<FiberIncidentDetailResponse>(detail.Value).Incident.Id);

        var board = Assert.IsType<OkObjectResult>(await controller.GetActiveBoard(CancellationToken.None));
        Assert.Equal(0, Assert.IsType<FiberIncidentBoardResponse>(board.Value).Totals.ActiveIncidentCount);

        var orders = Assert.IsType<OkObjectResult>(await controller.GetNetworkOrders(CancellationToken.None));
        Assert.Single(Assert.IsAssignableFrom<IReadOnlyList<NetworkOrderCircuitEntry>>(orders.Value));
    }

    [Fact]
    public async Task ActiveBoardRequiresPageAccessAndReturnsIncidentSpecificOverlays()
    {
        var filters = FiltersFor(nameof(FiberIncidentsController.GetActiveBoard));
        var viewer = PageViewer();
        Assert.Null(await RunFiltersAsync(filters, viewer));
        Assert.Equal(StatusCodes.Status403Forbidden,
            Assert.IsType<ObjectResult>(await RunFiltersAsync(filters, TestIdentity.User(9, "fiber-viewer", "analyst", [], [], []))).StatusCode);

        var incident = SampleDetail().Incident;
        var record = new FiberIncidentBoardRecord(incident,
            [new IncidentSection(3, incident.Id, "SPAN-1", "Span 1", "S1", "S2",
                "{\"type\":\"LineString\",\"coordinates\":[[-92.2,34.8],[-92.1,34.9]]}",
                100, "DAMAGED", null, null, "revision-1")], []);
        var store = new StubIncidentStore { BoardRecords = [record] };
        var controller = await CreateControllerAsync(viewer, incidents: store);

        var result = Assert.IsType<OkObjectResult>(await controller.GetActiveBoard(CancellationToken.None));
        var board = Assert.IsType<FiberIncidentBoardResponse>(result.Value);
        Assert.Equal(1, board.Totals.ActiveIncidentCount);
        Assert.Equal(1, board.Totals.UniqueActiveSpanCount);
        Assert.Equal("SPAN-1", Assert.Single(board.SpanOverlays).GisSpanId);
    }

    [Fact]
    public async Task StaffingAndAdditionalRouteMutationsRequireManageActionAndOfflineGisDoesNotWrite()
    {
        foreach (var method in new[]
                 {
                     nameof(FiberIncidentsController.CreateCompany),
                     nameof(FiberIncidentsController.CreateCrewType),
                     nameof(FiberIncidentsController.AssignCrewGroup),
                     nameof(FiberIncidentsController.UpdateCrewGroup),
                     nameof(FiberIncidentsController.RecordCrewGroupMilestone),
                     nameof(FiberIncidentsController.AddCircuits),
                     nameof(FiberIncidentsController.AddRoute),
                     nameof(FiberIncidentsController.RestoreRange),
                     nameof(FiberIncidentsController.AddNote),
                 })
        {
            var filters = FiltersFor(method);
            Assert.Equal(StatusCodes.Status403Forbidden,
                Assert.IsType<ObjectResult>(await RunFiltersAsync(filters, PageViewer())).StatusCode);
            Assert.Null(await RunFiltersAsync(filters, PageViewer("fiber.incidents.manage")));
        }

        var store = new StubIncidentStore();
        var controller = await CreateControllerAsync(Creator("fiber.incidents.manage"), incidents: store);
        var result = Assert.IsType<ObjectResult>(await controller.AddRoute(
            7, new AdditionalIncidentRouteRequest { StartSpliceId = "S1", EndSpliceId = "S2" }, CancellationToken.None));
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, result.StatusCode);
    }

    [Fact]
    public async Task ResponseMutationValidationReturns422BeforePersistence()
    {
        var controller = await CreateControllerAsync(Creator("fiber.incidents.manage"));

        Assert.IsType<UnprocessableEntityObjectResult>(await controller.CreateCompany(
            new IncidentCompanyRequest { Name = " " }, CancellationToken.None));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.AddCircuits(
            7, new AddIncidentCircuitsRequest { CircuitIds = [] }, CancellationToken.None));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.AddCircuits(
            7, new AddIncidentCircuitsRequest { CircuitIds = [44] }, CancellationToken.None));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.AssignCrewGroup(
            7, new CreateIncidentCrewGroupRequest { CrewTypeId = 1, CrewCount = 0, LeadNames = ["Lead"] }, CancellationToken.None));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.RecordCrewGroupMilestone(
            7, 1, new CrewGroupMilestoneRequest { Milestone = "UNKNOWN" }, CancellationToken.None));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.RestoreRange(
            7, new RestoreIncidentRangeRequest { RouteSnapshotId = 1, StartSpliceId = " ", EndSpliceId = "SPL-2" }, CancellationToken.None));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.AddNote(
            7, new IncidentNoteRequest { Body = "  " }, CancellationToken.None));

        var company = new IncidentCompany(12, "FiberCo", DateTime.UnixEpoch, null, DateTime.UnixEpoch, null, []);
        var existingCrewType = new IncidentCrewType(
            4, company.Id, company.Name, "Splicing", DateTime.UnixEpoch, null, DateTime.UnixEpoch, null);
        var crewStore = new StubIncidentStore { Companies = [company], CrewTypes = [existingCrewType] };
        var crewController = await CreateControllerAsync(Creator("fiber.incidents.manage"), incidents: crewStore);
        var initialGroupStore = new StubIncidentStore { CrewTypes = [existingCrewType] };
        var initialGroupController = await CreateControllerAsync(
            Creator("fiber.incidents.create"), incidents: initialGroupStore);
        var missingInitialContact = Assert.IsType<UnprocessableEntityObjectResult>(await initialGroupController.Create(
            new CreateFiberIncidentRequest
            {
                StartedAt = "2026-12-18T12:00:00-06:00",
                ALocation = "A",
                ZLocation = "Z",
                StartSpliceId = "S-1",
                EndSpliceId = "S-2",
                OnSiteContactName = "NOC",
                OnSiteContactPhone = "501-555-0101",
                InitialCrewGroups =
                [
                    new InitialIncidentCrewGroupRequest { CrewTypeId = 4, CrewCount = 1, LeadNames = ["Roster Lead"] },
                ],
            }, CancellationToken.None));
        var initialContactError = System.Text.Json.JsonSerializer.Serialize(missingInitialContact.Value);
        Assert.Contains("\"initialCrewGroups[0].phone\"", initialContactError);
        Assert.Contains("\"initialCrewGroups[0].email\"", initialContactError);

        var missingCrewContact = Assert.IsType<UnprocessableEntityObjectResult>(await crewController.AssignCrewGroup(
            7, new CreateIncidentCrewGroupRequest { CrewTypeId = 4, CrewCount = 1, LeadNames = ["Lead"] }, CancellationToken.None));
        Assert.Contains("\"fields\":[\"phone\",\"email\"]", System.Text.Json.JsonSerializer.Serialize(missingCrewContact.Value));

        var invalidCrewEmail = Assert.IsType<UnprocessableEntityObjectResult>(await crewController.AssignCrewGroup(
            7, new CreateIncidentCrewGroupRequest
            {
                CrewTypeId = 4, CrewCount = 1, LeadNames = ["Lead"], Phone = "501-555-0101", Email = "not an email",
            }, CancellationToken.None));
        Assert.Contains("\"fields\":[\"email\"]", System.Text.Json.JsonSerializer.Serialize(invalidCrewEmail.Value));

        var createdCrewType = Assert.IsType<ObjectResult>(await crewController.CreateCrewType(
            company.Id, new IncidentCrewTypeRequest { Name = "Splicing" },
            CancellationToken.None));
        Assert.Equal(StatusCodes.Status201Created, createdCrewType.StatusCode);
        var crewType = Assert.IsType<IncidentCrewType>(createdCrewType.Value);
        Assert.Equal("Splicing", crewType.Name);

        var updateStore = new StubIncidentStore
        {
            Companies = [company],
            CrewTypes = [existingCrewType],
        };
        var updateController = await CreateControllerAsync(Creator("fiber.incidents.manage"), incidents: updateStore);
        var invalidCrewTypeName = Assert.IsType<UnprocessableEntityObjectResult>(await updateController.UpdateCrewType(
            company.Id, existingCrewType.Id, new IncidentCrewTypeRequest { Name = " " }, CancellationToken.None));
        Assert.Contains("\"fields\":[\"name\"]", System.Text.Json.JsonSerializer.Serialize(invalidCrewTypeName.Value));

        var missingUpdateContact = Assert.IsType<UnprocessableEntityObjectResult>(await updateController.UpdateCrewGroup(
            7, 1, new UpdateIncidentCrewGroupRequest { CrewCount = 1, LeadNames = ["Lead"] }, CancellationToken.None));
        Assert.Contains("\"fields\":[\"phone\",\"email\"]", System.Text.Json.JsonSerializer.Serialize(missingUpdateContact.Value));

        var invalidUpdatePhone = Assert.IsType<UnprocessableEntityObjectResult>(await updateController.UpdateCrewGroup(
            7, 1, new UpdateIncidentCrewGroupRequest
            {
                CrewCount = 1, LeadNames = ["Lead"], Phone = "not a phone", Email = "lead@example.com",
            }, CancellationToken.None));
        Assert.Contains("\"fields\":[\"phone\"]", System.Text.Json.JsonSerializer.Serialize(invalidUpdatePhone.Value));

        var successfulUpdate = Assert.IsType<OkObjectResult>(await updateController.UpdateCrewType(
            company.Id, existingCrewType.Id, new IncidentCrewTypeRequest { Name = "Splicing" }, CancellationToken.None));
        var updatedCrewType = Assert.IsType<IncidentCrewType>(successfulUpdate.Value);
        Assert.Equal("Splicing", updatedCrewType.Name);

        var disconnectedProvider = new StubNetworkProvider
        {
            TraceResult = FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Disconnected, "route_disconnected"),
        };
        var disconnectedController = await CreateControllerAsync(
            Creator("fiber.incidents.manage"), provider: disconnectedProvider);
        Assert.IsType<UnprocessableEntityObjectResult>(await disconnectedController.AddRoute(
            7, new AdditionalIncidentRouteRequest { StartSpliceId = "S1", EndSpliceId = "S2" }, CancellationToken.None));
    }

    [Fact]
    public async Task IncidentUpdateActionsRequireOnlyTheDedicatedSendGrant()
    {
        foreach (var method in new[]
                 {
                     nameof(FiberIncidentsController.GetCommunications),
                     nameof(FiberIncidentsController.CreateCommunication),
                     nameof(FiberIncidentsController.UpdateCommunication),
                     nameof(FiberIncidentsController.SendCommunication),
                 })
        {
            var filters = FiltersFor(method);
            Assert.Equal(StatusCodes.Status403Forbidden,
                Assert.IsType<ObjectResult>(await RunFiltersAsync(filters, PageViewer())).StatusCode);
            var sender = PageViewer("fiber.incidents.communications.send");
            Assert.Null(await RunFiltersAsync(filters, sender));
        }
    }

    [Fact]
    public async Task CloseAndArtifactRetryRequireCloseGrantWhileHistoryAndDownloadRequirePage()
    {
        foreach (var method in new[]
                 {
                     nameof(FiberIncidentsController.Close),
                     nameof(FiberIncidentsController.RetryKmz),
                 })
        {
            var filters = FiltersFor(method);
            Assert.Equal(StatusCodes.Status403Forbidden,
                Assert.IsType<ObjectResult>(await RunFiltersAsync(filters, PageViewer())).StatusCode);
            Assert.Null(await RunFiltersAsync(filters, PageViewer("fiber.incidents.close")));
        }

        Assert.Null(await RunFiltersAsync(FiltersFor(nameof(FiberIncidentsController.GetHistory)), PageViewer()));
        Assert.Null(await RunFiltersAsync(FiltersFor(nameof(FiberIncidentsController.DownloadKmz)), PageViewer()));
    }

    [Fact]
    public async Task CloseRequiresUnresolvedConfirmationAndReasonAndUnavailableKmzReturnsConflict()
    {
        var store = new StubIncidentStore
        {
            ExistingDetail = SampleDetail() with
            {
                Sections = [new IncidentSection(1, 7, "SPAN-1", "Span 1", "S1", "S2", "{}", null, "DAMAGED", null, null, null)],
            },
            Artifact = new IncidentArtifact(1, 7, "KMZ", "UNAVAILABLE", "application/vnd.google-earth.kmz",
                "fiber-incident-7.kmz", null, null, null, null, null),
        };
        var controller = await CreateControllerAsync(Creator("fiber.incidents.close"), incidents: store);

        var notConfirmed = Assert.IsAssignableFrom<ObjectResult>(await controller.Close(7,
            new CloseFiberIncidentRequest { ConfirmUnrestored = false }, CancellationToken.None));
        Assert.Equal(StatusCodes.Status409Conflict, notConfirmed.StatusCode);
        var missingReason = Assert.IsType<UnprocessableEntityObjectResult>(await controller.Close(7,
            new CloseFiberIncidentRequest { ConfirmUnrestored = true }, CancellationToken.None));
        Assert.Equal(StatusCodes.Status422UnprocessableEntity, missingReason.StatusCode);

        var unavailable = Assert.IsAssignableFrom<ObjectResult>(await controller.DownloadKmz(7, CancellationToken.None));
        Assert.Equal(StatusCodes.Status409Conflict, unavailable.StatusCode);
    }

    [Fact]
    public async Task SuccessfulCloseStartsAnAiBriefAndReturnsItsGenerationId()
    {
        var store = new StubIncidentStore { ExistingDetail = SampleDetail() };
        var generation = new StubFiberIncidentBriefGenerationTrigger();
        var controller = await CreateControllerAsync(
            Creator("fiber.incidents.close"), incidents: store, briefGeneration: generation);

        var result = Assert.IsType<OkObjectResult>(await controller.Close(
            7, new CloseFiberIncidentRequest(), CancellationToken.None));
        var response = Assert.IsType<FiberIncidentClosureResponse>(result.Value);

        Assert.Equal([7], generation.IncidentIds);
        Assert.Equal(generation.GenerationId, response.BriefGenerationId);
        Assert.Equal("CLOSED", response.Incident.Incident.Status);
    }

    [Fact]
    public async Task AddCircuitsSnapshotsReferenceRowsAndReturnsUpdatedIncidentDetail()
    {
        var row = new NetworkOrderCircuitEntry(44, "North Substation", "River Crossing", "NO-44", "FiberCo", [], 0);
        var store = new StubIncidentStore();
        var directories = new StubDirectoryStore { NetworkOrders = [row] };
        var controller = await CreateControllerAsync(
            Creator("fiber.incidents.manage"), incidents: store, directories: directories);

        var result = Assert.IsType<OkObjectResult>(await controller.AddCircuits(
            7, new AddIncidentCircuitsRequest { CircuitIds = [44] }, CancellationToken.None));

        var response = Assert.IsType<FiberIncidentDetailResponse>(result.Value);
        Assert.Equal(7, response.Incident.Id);
        Assert.Equal("NO-44", Assert.Single(store.AddedCircuits).CircuitNetworkOrderId);
        Assert.Equal(44, store.AddedCircuits.Single().SourceDirectoryId);
    }

    [Fact]
    public async Task CommunicationRoutesRequireIncidentSendActionWithoutOperationalEmailPage()
    {
        foreach (var method in new[]
                 {
                     nameof(FiberIncidentsController.GetCommunications),
                     nameof(FiberIncidentsController.CreateCommunication),
                     nameof(FiberIncidentsController.UpdateCommunication),
                     nameof(FiberIncidentsController.SendCommunication),
                 })
        {
            var filters = FiltersFor(method);
            Assert.Equal(StatusCodes.Status403Forbidden,
                Assert.IsType<ObjectResult>(await RunFiltersAsync(filters, PageViewer())).StatusCode);
            Assert.Null(await RunFiltersAsync(filters, PageViewer("fiber.incidents.communications.send")));
        }
    }

    [Fact]
    public async Task NetworkLayerRejectsInvalidBoundsAndReturnsFreshnessHeaders()
    {
        var provider = new StubNetworkProvider
        {
            LayerResult = FiberNetworkResult<FiberNetworkLayer>.Success(new FiberNetworkLayer(
                "{\"type\":\"FeatureCollection\",\"features\":[]}",
                "fiber-span",
                "Fiber spans",
                "revision-3",
                new DateTime(2026, 12, 15, 20, 0, 0, DateTimeKind.Utc))),
        };
        var controller = await CreateControllerAsync(PageViewer(), provider: provider);

        Assert.IsType<UnprocessableEntityObjectResult>(await controller.GetNetworkLayer("NaN,34,-92,35", CancellationToken.None));
        Assert.Equal(0, provider.LayerCalls);

        var result = Assert.IsType<ContentResult>(await controller.GetNetworkLayer("-93,34,-92,35", CancellationToken.None));
        Assert.Equal("application/geo+json", result.ContentType);
        Assert.Equal(provider.LayerResult.Value!.GeoJson, result.Content);
        Assert.Equal("revision-3", controller.Response.Headers["X-Source-Revision"]);
        Assert.Equal(provider.LayerResult.Value.RetrievedAtUtc.ToString("O"), controller.Response.Headers["X-Source-Retrieved-At"]);
        Assert.Equal(1, provider.LayerCalls);

        var unavailable = new StubNetworkProvider
        {
            LayerResult = FiberNetworkResult<FiberNetworkLayer>.Failed(FiberNetworkFailure.Unavailable, "fiber_network_unavailable"),
        };
        var offlineController = await CreateControllerAsync(PageViewer(), provider: unavailable);
        var offline = Assert.IsType<ObjectResult>(await offlineController.GetNetworkLayer("-93,34,-92,35", CancellationToken.None));
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, offline.StatusCode);
    }

    private static CreateFiberIncidentRequest ValidRequest(string startedAt = "2026-12-15T08:00:00-06:00") => new()
    {
        StartedAt = startedAt,
        ALocation = "North Substation",
        ZLocation = "River Crossing",
        StartSpliceId = "SPLICE-A",
        EndSpliceId = "SPLICE-B",
        OnSiteContactName = "NOC Operator",
        OnSiteContactPhone = "501-555-0101",
        CircuitIds = [],
        InitialCrewGroups = [],
    };

    private static FiberIncidentDetail SampleDetail() => new(
        new FiberIncident(7, "ACTIVE", DateTime.UtcNow, "A", "B", "S1", "S2", "Contact", null, "noc@example.com",
            "PENDING", null, null, null, null, null, DateTime.UtcNow, 9, DateTime.UtcNow, null, null),
        [], [], [], [], [], [], []);

    private static AuthenticatedUser PageViewer(params string[] actions) => TestIdentity.User(
        9, "fiber-viewer", "analyst", ["page.fiber-incidents"], actions, []);

    private static AuthenticatedUser Creator(params string[] actions) => TestIdentity.User(
        9, "fiber-creator", "analyst", ["page.fiber-incidents"],
        actions.Length == 0 ? ["fiber.incidents.create"] : actions, []);

    private static async Task<FiberIncidentsController> CreateControllerAsync(
        AuthenticatedUser user,
        StubNetworkProvider? provider = null,
        StubIncidentStore? incidents = null,
        StubDirectoryStore? directories = null,
        StubFiberIncidentBriefGenerationTrigger? briefGeneration = null)
    {
        provider ??= new StubNetworkProvider();
        directories ??= new StubDirectoryStore();
        var incidentStore = incidents ?? new StubIncidentStore();
        briefGeneration ??= new StubFiberIncidentBriefGenerationTrigger();
        var incidentCommands = new FiberIncidentCommands(incidentStore, provider, directories);
        var context = await AuthenticatedContextAsync(user, "/api/v1/fiber-incidents");
        var controller = new FiberIncidentsController(
            incidentCommands,
            new FiberIncidentBoardQueries(incidentStore, provider),
            new FiberIncidentResponseCommands(incidentStore, provider),
            new FiberIncidentTimelineCommands(incidentStore),
            new IncidentCommunicationCommands(incidentStore, directories, new StubIncidentEmailSender()),
            new FiberIncidentClosureCommands(incidentStore, new StubArtifactWriter(), provider),
            new SettingsReferenceDirectoryCommands(directories),
            provider,
            briefGeneration)
        {
            ControllerContext = new ControllerContext { HttpContext = context },
        };
        return controller;
    }

    private static async Task<IActionResult?> RunFiltersAsync(
        IEnumerable<IAuthorizationFilter> filters,
        AuthenticatedUser user)
    {
        var context = await AuthenticatedContextAsync(user, "/api/v1/fiber-incidents");
        var authorization = new AuthorizationFilterContext(
            new ActionContext(context, new RouteData(), new ActionDescriptor()), []);
        foreach (var filter in filters) filter.OnAuthorization(authorization);
        return authorization.Result;
    }

    private static async Task<DefaultHttpContext> AuthenticatedContextAsync(AuthenticatedUser user, string path)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = path;
        context.Request.Headers["Authorization"] = "Bearer test-token";
        var middleware = new SessionAuthenticationMiddleware(
            _ => Task.CompletedTask,
            NullLogger<SessionAuthenticationMiddleware>.Instance);
        await middleware.InvokeAsync(context, new StubSessionResolver(user));
        return context;
    }

    private static IAuthorizationFilter[] FiltersFor(string methodName) =>
        typeof(FiberIncidentsController).GetCustomAttributes(inherit: true)
            .Concat(typeof(FiberIncidentsController).GetMethod(methodName)!.GetCustomAttributes(inherit: true))
            .OfType<IAuthorizationFilter>()
            .ToArray();

    private sealed class StubSessionResolver(AuthenticatedUser user) : IUserSessionResolver
    {
        public Task<AuthenticatedUser?> ResolveAsync(string token, CancellationToken cancellationToken) =>
            Task.FromResult<AuthenticatedUser?>(user);
    }

    private sealed class StubNetworkProvider : IFiberNetworkProvider
    {
        public FiberNetworkResult<FiberNetworkRoute> TraceResult { get; init; } =
            FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Unavailable, "not_verified");
        public FiberNetworkResult<FiberNetworkLayer> LayerResult { get; init; } =
            FiberNetworkResult<FiberNetworkLayer>.Failed(FiberNetworkFailure.Unavailable, "not_verified");
        public int LayerCalls { get; private set; }
        public int TraceCalls { get; private set; }

        public Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteAsync(FiberRouteQuery query, CancellationToken cancellationToken)
        {
            TraceCalls++;
            return Task.FromResult(TraceResult);
        }

        public Task<FiberNetworkResult<FiberNetworkLayer>> GetLayerAsync(FiberNetworkBounds bounds, CancellationToken cancellationToken)
        {
            LayerCalls++;
            return Task.FromResult(LayerResult);
        }

        public IReadOnlyList<FiberNetworkLinkStatus> GetLinkStatuses() => [];
    }

    private sealed class StubIncidentEmailSender : IIncidentOperationalEmailSender
    {
        public Task<IncidentEmailDeliveryResult> SendAsync(
            NocIfc.Application.Features.OperationalEmail.OperationalEmailSendInput input,
            int actorUserId,
            CancellationToken cancellationToken) =>
            Task.FromResult(new IncidentEmailDeliveryResult("FAILED", null, null, null, "fixture failure"));
    }

    private sealed class StubArtifactWriter : IFiberIncidentArtifactWriter
    {
        public IncidentArtifact BuildKmz(FiberIncidentDetail incident) =>
            new(0, incident.Incident.Id, "KMZ", "UNAVAILABLE", "application/vnd.google-earth.kmz",
                $"fiber-incident-{incident.Incident.Id}.kmz", null, null, null, DateTime.UtcNow, null);
    }

    private sealed class StubFiberIncidentBriefGenerationTrigger : IFiberIncidentBriefGenerationTrigger
    {
        public Guid GenerationId { get; } = Guid.NewGuid();
        public List<int> IncidentIds { get; } = [];

        public Guid StartFiberIncident(int incidentId)
        {
            IncidentIds.Add(incidentId);
            return GenerationId;
        }
    }

    private sealed class StubIncidentStore : IFiberIncidentStore
    {
        public int CreateCount { get; private set; }
        public FiberIncidentDetail? ExistingDetail { get; init; }
        public IReadOnlyList<FiberIncidentBoardRecord> BoardRecords { get; init; } = [];
        public IReadOnlyList<IncidentCompany> Companies { get; init; } = [];
        public IReadOnlyList<IncidentCrewType> CrewTypes { get; init; } = [];
        public IncidentArtifact? Artifact { get; init; }
        public IncidentArtifact? SavedArtifact { get; private set; }
        public FiberIncidentDetail? ClosedDetail { get; private set; }
        public FiberIncident? CreatedIncident { get; private set; }
        public IncidentRouteSnapshot? CreatedRoute { get; private set; }
        public IncidentCrewType? SavedCrewType { get; private set; }
        public AuthenticatedUser? Actor { get; private set; }
        public IReadOnlyList<IncidentCircuitSnapshot> AddedCircuits { get; private set; } = [];

        public Task<FiberIncidentDetail?> GetAsync(int incidentId, CancellationToken cancellationToken) =>
            Task.FromResult(ExistingDetail);

        public Task<IReadOnlyList<FiberIncidentBoardRecord>> GetActiveBoardAsync(CancellationToken cancellationToken) =>
            Task.FromResult(BoardRecords);

        public Task<IReadOnlyList<IncidentCompany>> GetCompaniesAsync(CancellationToken cancellationToken) =>
            Task.FromResult(Companies);

        public Task<IReadOnlyList<IncidentCrewType>> GetCrewTypesAsync(CancellationToken cancellationToken) =>
            Task.FromResult(CrewTypes);

        public Task<IncidentCompany> CreateCompanyAsync(IncidentCompany company, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<IncidentCompany> UpdateCompanyAsync(IncidentCompany company, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task DeleteCompanyAsync(int companyId, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<IncidentCrewType> CreateCrewTypeAsync(IncidentCrewType crewType, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            Task.FromResult(crewType with
            {
                CompanyName = Companies.FirstOrDefault(company => company.Id == crewType.CompanyId)?.Name ?? crewType.CompanyName,
            });

        public Task<IncidentCrewType> UpdateCrewTypeAsync(IncidentCrewType crewType, AuthenticatedUser actor, CancellationToken cancellationToken)
        {
            SavedCrewType = crewType;
            return Task.FromResult(crewType);
        }

        public Task DeleteCrewTypeAsync(int crewTypeId, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<FiberIncidentDetail> AssignCrewGroupAsync(int incidentId, int crewTypeId, int crewCount,
            IReadOnlyList<string> leadNames, string? leadName, string? phone, string? email,
            AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<FiberIncidentDetail> UpdateCrewGroupAsync(int incidentId, int crewGroupId, int crewCount,
            IReadOnlyList<string> leadNames, string? leadName, string? phone, string? email,
            AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<FiberIncidentDetail> UpdateCrewGroupMilestoneAsync(int incidentId, int crewGroupId, string milestone, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<FiberIncidentDetail> AddCircuitsAsync(int incidentId, IReadOnlyList<IncidentCircuitSnapshot> circuits, AuthenticatedUser actor, CancellationToken cancellationToken)
        {
            AddedCircuits = circuits;
            var detail = ExistingDetail ?? SampleDetail();
            var appended = circuits.Select((circuit, index) => circuit with
            {
                Id = detail.Circuits.Count + index + 1,
                IncidentId = incidentId,
                DisplayOrder = detail.Circuits.Count + index,
            });
            return Task.FromResult(detail with { Circuits = detail.Circuits.Concat(appended).ToArray() });
        }

        public Task<FiberIncidentDetail> AddRouteAsync(int incidentId, IncidentRouteSnapshot route, FiberNetworkRoute networkRoute, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<FiberIncidentDetail> RestoreRangeAsync(int incidentId, int routeSnapshotId, string startSpliceId, string endSpliceId, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<FiberIncidentDetail> AddNoteAsync(int incidentId, string body, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<IReadOnlyList<IncidentCommunicationDetail>> GetCommunicationsAsync(int incidentId, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<IncidentCommunicationDetail>>([]);

        public Task<IncidentCommunicationDetail?> GetCommunicationAsync(int incidentId, int communicationId, CancellationToken cancellationToken) =>
            Task.FromResult<IncidentCommunicationDetail?>(null);

        public Task<IncidentCommunicationDetail> CreateCommunicationAsync(IncidentCommunication communication, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<IncidentCommunicationDetail> UpdateCommunicationAsync(int incidentId, IncidentCommunication communication, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<IReadOnlyList<IncidentCommunicationDelivery>> BeginCommunicationSendAsync(int incidentId, int communicationId, IReadOnlyList<IncidentCommunicationDelivery> deliveries, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<IncidentCommunicationDetail> CompleteCommunicationDeliveryAsync(int incidentId, int communicationId, int communicationDeliveryId, string status, int? operationalEmailId, int? deliveryId, DateTime? sentAtUtc, string? failureDetail, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<IReadOnlyList<FiberIncident>> GetHistoryAsync(int? beforeId, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<FiberIncident>>([]);

        public Task<IncidentArtifact?> GetArtifactAsync(int incidentId, CancellationToken cancellationToken) =>
            Task.FromResult(SavedArtifact ?? Artifact);

        public Task<FiberIncidentDetail> CloseIncidentAsync(int incidentId, DateTime expectedUpdatedAtUtc, bool confirmUnrestored, string? closureReason, string closureBrief, DateTime closedAtUtc, IncidentArtifact artifact, AuthenticatedUser actor, CancellationToken cancellationToken)
        {
            var detail = ExistingDetail ?? throw new InvalidOperationException("Fixture incident not found.");
            var closed = detail with
            {
                Incident = detail.Incident with
                {
                    Status = "CLOSED",
                    ClosureReason = closureReason,
                    ClosureBrief = closureBrief,
                    ClosureBriefGeneratedAtUtc = closedAtUtc,
                    UpdatedAtUtc = closedAtUtc,
                    ClosedAtUtc = closedAtUtc,
                    ClosedBy = actor.Id,
                },
            };
            ClosedDetail = closed;
            SavedArtifact = artifact;
            return Task.FromResult(closed);
        }

        public Task<IncidentArtifact> SaveArtifactRetryAsync(int incidentId, IncidentArtifact artifact, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task RecordArtifactRetryUnavailableAsync(int incidentId, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<FiberIncidentDetail> CreateAsync(
            FiberIncident incident,
            IReadOnlyList<IncidentCircuitSnapshot> circuits,
            IReadOnlyList<IncidentCrewGroup> initialCrewGroups,
            IncidentRouteSnapshot initialRoute,
            FiberNetworkRoute? route,
            AuthenticatedUser actor,
            CancellationToken cancellationToken)
        {
            CreateCount++;
            CreatedIncident = incident;
            CreatedRoute = initialRoute;
            Actor = actor;
            return Task.FromResult(new FiberIncidentDetail(incident, [initialRoute], [], [], [], circuits, initialCrewGroups, []));
        }
    }

    private sealed class StubDirectoryStore : ISettingsReferenceDirectoryStore
    {
        public IReadOnlyList<FiberEmailContactEntry> FiberContacts { get; init; } = [];
        public IReadOnlyList<NetworkOrderCircuitEntry> NetworkOrders { get; init; } = [];

        public Task<IReadOnlyList<FiberEmailContactEntry>> GetFiberAsync(CancellationToken cancellationToken) =>
            Task.FromResult(FiberContacts);
        public Task<IReadOnlyList<FiberEmailContactEntry>> ReplaceFiberAsync(IReadOnlyList<FiberEmailContactValue> contacts, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotImplementedException();
        public Task<IReadOnlyList<OnpageEmailContactEntry>> GetOnpageAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<OnpageEmailContactEntry>>([]);
        public Task<IReadOnlyList<OnpageEmailContactEntry>> ReplaceOnpageAsync(IReadOnlyList<OnpageEmailContactValue> contacts, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotImplementedException();
        public Task<IReadOnlyList<NetworkOrderCircuitEntry>> GetNetworkOrdersAsync(CancellationToken cancellationToken) =>
            Task.FromResult(NetworkOrders);
        public Task<IReadOnlyList<NetworkOrderCircuitEntry>> ReplaceNetworkOrdersAsync(IReadOnlyList<NetworkOrderCircuitValue> records, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotImplementedException();
    }
}
