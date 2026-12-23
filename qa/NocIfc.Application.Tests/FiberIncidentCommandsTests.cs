using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Settings;
using NocIfc.Tests;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class FiberIncidentCommandsTests
{
    [Fact]
    public async Task UnavailableGisCreatesPendingIncidentWithCircuitAndCrewGroupSnapshots()
    {
        var store = new CaptureIncidentStore();
        var provider = new StubNetworkProvider(FiberNetworkFixtures.UnavailableRoute());
        var command = CreateCommands(store, provider);

        await command.CreateAsync(ValidInput(), Actor(), CancellationToken.None);

        Assert.Equal(1, store.CreateCount);
        Assert.Equal("PENDING", store.Incident!.RouteState);
        Assert.Equal("PENDING", store.Route!.RouteState);
        Assert.Equal(new DateTime(2026, 12, 15, 15, 0, 0, DateTimeKind.Utc), store.Incident.StartedAtUtc);
        Assert.Equal("SPL-100", store.Incident.StartSpliceId);
        Assert.Equal("SPL-220", store.Incident.EndSpliceId);
        Assert.Equal(new FiberRouteQuery("SPL-100", "SPL-220"), provider.LastQuery);
        Assert.Equal("NO-22", Assert.Single(store.Circuits).CircuitNetworkOrderId);
        var crewGroup = Assert.Single(store.CrewGroups);
        Assert.Equal(2, crewGroup.CrewCount);
        Assert.Equal("FiberCo", crewGroup.CompanyName);
        Assert.Equal("Splicing", crewGroup.CrewTypeName);
        Assert.Equal(["Lead 7", "Lead 8"], crewGroup.LeadNames);
    }

    [Fact]
    public async Task AddCircuitsSnapshotsConfiguredRowsInTheRequestedOrder()
    {
        var first = new NetworkOrderCircuitEntry(3, "North Substation", "River Crossing", "NO-22", "FiberCo", [], 0);
        var second = new NetworkOrderCircuitEntry(4, "River Crossing", "South Feeder", "NO-23", "FiberCo", [], 1);
        var store = new CaptureIncidentStore();
        var directories = new StubDirectoryStore { NetworkOrders = [first, second] };
        var command = new FiberIncidentCommands(store,
            new StubNetworkProvider(FiberNetworkFixtures.UnavailableRoute()), directories);

        var detail = await command.AddCircuitsAsync(7, [4, 3], Actor(), CancellationToken.None);

        Assert.Equal(1, store.AddCircuitsCount);
        Assert.Equal([4, 3], store.AddedCircuits.Select(circuit => circuit.SourceDirectoryId).ToArray());
        Assert.Equal(["NO-23", "NO-22"], store.AddedCircuits.Select(circuit => circuit.CircuitNetworkOrderId).ToArray());
        Assert.Equal([0, 1], store.AddedCircuits.Select(circuit => circuit.DisplayOrder).ToArray());
        Assert.Equal(7, detail.Incident.Id);
    }

    [Fact]
    public async Task AddCircuitsRejectsEmptyDuplicateUnknownAndOversizedSelections()
    {
        var store = new CaptureIncidentStore();
        var command = CreateCommands(store, new StubNetworkProvider(FiberNetworkFixtures.UnavailableRoute()));

        await Assert.ThrowsAsync<ArgumentException>(() => command.AddCircuitsAsync(7, [], Actor(), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => command.AddCircuitsAsync(7, [0], Actor(), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => command.AddCircuitsAsync(7, [3, 3], Actor(), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => command.AddCircuitsAsync(7, [999], Actor(), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => command.AddCircuitsAsync(
            7, Enumerable.Range(1, 251).ToArray(), Actor(), CancellationToken.None));

        Assert.Equal(0, store.AddCircuitsCount);
    }

    [Theory]
    [InlineData(FiberNetworkFailure.InvalidRoute, "fiber_route_start_station_id_not_found", "Start station ID 'SPL-100' was not found")]
    [InlineData(FiberNetworkFailure.Disconnected, "fiber_route_disconnected", "No connected route exists")]
    [InlineData(FiberNetworkFailure.Disconnected, "fiber_route_start_unattached", "Start station ID 'SPL-100' resolves to a point")]
    [InlineData(FiberNetworkFailure.Disconnected, "fiber_route_end_unattached", "End station ID 'SPL-220' resolves to a point")]
    [InlineData(FiberNetworkFailure.Ambiguous, "fiber_route_multiple_paths", "Multiple existing-cable routes")]
    public async Task ConfirmedInvalidOrAmbiguousRouteIsExplainedAndNotSaved(
        FiberNetworkFailure failure,
        string errorCode,
        string expectedMessage)
    {
        var store = new CaptureIncidentStore();
        var provider = new StubNetworkProvider(FiberNetworkResult<FiberNetworkRoute>.Failed(failure, errorCode));
        var command = CreateCommands(store, provider);

        var exception = await Assert.ThrowsAsync<ArgumentException>(
            () => command.CreateAsync(ValidInput(), Actor(), CancellationToken.None));

        Assert.Contains(expectedMessage, exception.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, store.CreateCount);
    }

    [Fact]
    public async Task PreviewReportsRouteReasonOrPendingWithoutWriting()
    {
        var store = new CaptureIncidentStore();
        var ready = await CreateCommands(store, new StubNetworkProvider(FiberNetworkResult<FiberNetworkRoute>.Success(FiberNetworkFixtures.ConnectedRoute())))
            .PreviewRouteAsync("SPL-100", "SPL-220", CancellationToken.None);
        var invalid = await CreateCommands(store, new StubNetworkProvider(FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Ambiguous, "fiber_route_multiple_paths")))
            .PreviewRouteAsync("SPL-100", "SPL-220", CancellationToken.None);
        var unverified = await CreateCommands(store, new StubNetworkProvider(FiberNetworkFixtures.UnavailableRoute()))
            .PreviewRouteAsync("SPL-100", "SPL-220", CancellationToken.None);

        Assert.Equal("READY", ready.Status);
        Assert.Equal(2, ready.Route!.Spans.Count);
        Assert.Equal("INVALID", invalid.Status);
        Assert.Contains("within 10%", invalid.Message);
        Assert.Equal("UNVERIFIED", unverified.Status);
        Assert.Equal(0, store.CreateCount);
        await Assert.ThrowsAsync<ArgumentException>(() => CreateCommands(store, new StubNetworkProvider(FiberNetworkFixtures.UnavailableRoute()))
            .PreviewRouteAsync(" ", "SPL-220", CancellationToken.None));
    }

    [Fact]
    public async Task ConnectedRouteSnapshotsProvenanceAndRejectsBrokenSpanOrder()
    {
        var store = new CaptureIncidentStore();
        var route = FiberNetworkFixtures.ConnectedRoute();
        var command = CreateCommands(store, new StubNetworkProvider(FiberNetworkResult<FiberNetworkRoute>.Success(route)));

        await command.CreateAsync(ValidInput(), Actor(), CancellationToken.None);

        Assert.Equal("READY", store.Incident!.RouteState);
        Assert.Equal("fixture-revision-1", store.Incident.RouteSourceRevision);
        Assert.Equal(2, route.Spans.Count);
        Assert.Equal(4_000, store.Route!.TotalMeasuredLengthM);

        var brokenRoute = route with { Spans = [route.Spans[0], route.Spans[1] with { FromNodeId = "OTHER" }] };
        var brokenStore = new CaptureIncidentStore();
        var brokenCommand = CreateCommands(brokenStore,
            new StubNetworkProvider(FiberNetworkResult<FiberNetworkRoute>.Success(brokenRoute)));
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => brokenCommand.CreateAsync(ValidInput(), Actor(), CancellationToken.None));
        Assert.Equal(0, brokenStore.CreateCount);
    }

    [Fact]
    public async Task ContactMethodAndPhoneAreValidatedBeforeCallingGis()
    {
        var provider = new StubNetworkProvider(FiberNetworkFixtures.UnavailableRoute());
        var command = CreateCommands(new CaptureIncidentStore(), provider);

        await Assert.ThrowsAsync<ArgumentException>(() => command.CreateAsync(
            ValidInput() with { OnSiteContactPhone = null, OnSiteContactEmail = null }, Actor(), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => command.CreateAsync(
            ValidInput() with { OnSiteContactPhone = "not a phone" }, Actor(), CancellationToken.None));

        Assert.Equal(0, provider.TraceCalls);
    }

    [Fact]
    public async Task InitialCrewGroupsRequireConfiguredTypesValidCountsLeadNamesAndContacts()
    {
        var store = new CaptureIncidentStore();
        var provider = new StubNetworkProvider(FiberNetworkFixtures.UnavailableRoute());
        var command = CreateCommands(store, provider);

        await Assert.ThrowsAsync<ArgumentException>(() => command.CreateAsync(
            ValidInput() with { InitialCrewGroups = [new InitialIncidentCrewGroupInput(999, 1, ["Lead"], "Lead", "501-555-0101")] },
            Actor(), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => command.CreateAsync(
            ValidInput() with { InitialCrewGroups = [new InitialIncidentCrewGroupInput(4, 0, ["Lead"], "Lead", "501-555-0101")] },
            Actor(), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => command.CreateAsync(
            ValidInput() with { InitialCrewGroups = [new InitialIncidentCrewGroupInput(4, 1, ["Lead", " lead "], "Lead", "501-555-0101")] },
            Actor(), CancellationToken.None));

        var missingContact = await Assert.ThrowsAsync<FiberIncidentFieldValidationException>(() => command.CreateAsync(
            ValidInput() with { InitialCrewGroups = [new InitialIncidentCrewGroupInput(4, 1, ["Lead"])] },
            Actor(), CancellationToken.None));
        Assert.Equal(["initialCrewGroups[0].phone", "initialCrewGroups[0].email"], missingContact.Fields);

        var invalidEmail = await Assert.ThrowsAsync<FiberIncidentFieldValidationException>(() => command.CreateAsync(
            ValidInput() with { InitialCrewGroups = [new InitialIncidentCrewGroupInput(4, 1, ["Lead"], "Lead", null, "bad")] },
            Actor(), CancellationToken.None));
        Assert.Equal(["initialCrewGroups[0].email"], invalidEmail.Fields);

        Assert.Equal(0, store.CreateCount);
        Assert.Equal(0, provider.TraceCalls);
    }

    [Fact]
    public async Task CrewTypeConfigurationRequiresOnlyAValidName()
    {
        var company = new IncidentCompany(3, "FiberCo", DateTime.UnixEpoch, null, DateTime.UnixEpoch, null, []);
        var store = new CaptureIncidentStore { Companies = [company] };
        var commands = new FiberIncidentResponseCommands(store,
            new StubNetworkProvider(FiberNetworkFixtures.UnavailableRoute()));

        var created = await commands.CreateCrewTypeAsync(
            company.Id, new IncidentCrewTypeInput(" Splicing "), Actor(), CancellationToken.None);
        Assert.Equal("Splicing", created.Name);
        Assert.Equal(company.Name, created.CompanyName);

        var invalidName = await Assert.ThrowsAsync<IncidentCrewTypeValidationException>(() =>
            commands.CreateCrewTypeAsync(company.Id, new IncidentCrewTypeInput(" "), Actor(), CancellationToken.None));
        Assert.Equal(["name"], invalidName.Fields);

        var updated = await commands.UpdateCrewTypeAsync(
            company.Id, 4, new IncidentCrewTypeInput(" Updated Splicing "), Actor(), CancellationToken.None);
        Assert.Equal("Updated Splicing", updated.Name);
    }

    [Fact]
    public async Task CrewGroupLeadContactsAreRequiredValidatedAndNormalizedOnAssignmentAndUpdate()
    {
        var store = new CaptureIncidentStore();
        var commands = new FiberIncidentResponseCommands(store,
            new StubNetworkProvider(FiberNetworkFixtures.UnavailableRoute()));

        var missingContact = await Assert.ThrowsAsync<FiberIncidentFieldValidationException>(() =>
            commands.AssignCrewGroupAsync(1, new IncidentCrewGroupInput(4, 2, ["Lead"], "Contact Lead"),
                Actor(), CancellationToken.None));
        Assert.Equal(["phone", "email"], missingContact.Fields);

        var invalidPhone = await Assert.ThrowsAsync<FiberIncidentFieldValidationException>(() =>
            commands.UpdateCrewGroupAsync(1, 2,
                new UpdateIncidentCrewGroupInput(2, ["Lead"], "Contact Lead", "not a phone", "lead@example.com"),
                Actor(), CancellationToken.None));
        Assert.Equal(["phone"], invalidPhone.Fields);

        await Assert.ThrowsAsync<NotImplementedException>(() => commands.AssignCrewGroupAsync(1,
            new IncidentCrewGroupInput(4, 2, ["Lead"], "  Contact Lead  ", " (501) 555-0101 x2 ", " lead@example.com "),
            Actor(), CancellationToken.None));
        Assert.Equal(("Contact Lead", "(501) 555-0101 x2", "lead@example.com"), store.LastCrewGroupContact!.Value);

        await Assert.ThrowsAsync<NotImplementedException>(() => commands.AssignCrewGroupAsync(1,
            new IncidentCrewGroupInput(4, 2, ["Lead"], "  ", "501-555-0110", null),
            Actor(), CancellationToken.None));
        Assert.Equal(((string?)null, "501-555-0110", (string?)null), store.LastCrewGroupContact!.Value);

        await Assert.ThrowsAsync<NotImplementedException>(() => commands.AssignCrewGroupAsync(1,
            new IncidentCrewGroupInput(4, 2, ["Lead"], " ", null, " lead@example.com "),
            Actor(), CancellationToken.None));
        Assert.Equal(((string?)null, (string?)null, "lead@example.com"), store.LastCrewGroupContact!.Value);

        var invalidLeadName = await Assert.ThrowsAsync<FiberIncidentFieldValidationException>(() =>
            commands.AssignCrewGroupAsync(1,
                new IncidentCrewGroupInput(4, 2, ["Lead"], new string('x', 129), "501-555-0101"),
                Actor(), CancellationToken.None));
        Assert.Equal(["leadName"], invalidLeadName.Fields);

        await Assert.ThrowsAsync<NotImplementedException>(() => commands.UpdateCrewGroupAsync(1, 2,
            new UpdateIncidentCrewGroupInput(2, ["Lead"], "  Updated Lead ", "501-555-0101", null),
            Actor(), CancellationToken.None));
        Assert.Equal(("Updated Lead", "501-555-0101", null), store.LastCrewGroupContact!.Value);
    }

    [Fact]
    public async Task AdditionalRouteStaysUnavailableUntilGisIsVerified()
    {
        var commands = new FiberIncidentResponseCommands(new CaptureIncidentStore(),
            new StubNetworkProvider(FiberNetworkFixtures.UnavailableRoute()));

        var error = await Assert.ThrowsAsync<FiberIncidentUnavailableException>(() => commands.AddRouteAsync(
            1, "SPL-100", "SPL-220", Actor(), CancellationToken.None));

        Assert.Equal("fiber_network_unavailable", error.ErrorCode);
    }

    [Fact]
    public async Task AdditionalRouteExplainsDisconnectedStationIds()
    {
        var provider = new StubNetworkProvider(FiberNetworkResult<FiberNetworkRoute>.Failed(
            FiberNetworkFailure.Disconnected, "fiber_route_disconnected"));
        var commands = new FiberIncidentResponseCommands(new CaptureIncidentStore(), provider);

        var error = await Assert.ThrowsAsync<ArgumentException>(() => commands.AddRouteAsync(
            1, "STATION-A", "STATION-Z", Actor(), CancellationToken.None));

        Assert.Contains("No connected route exists", error.Message, StringComparison.Ordinal);
        Assert.Equal(new FiberRouteQuery("STATION-A", "STATION-Z"), provider.LastQuery);
    }

    [Fact]
    public async Task TimelineCommandRejectsEmptyOrOversizedNotes()
    {
        var commands = new FiberIncidentTimelineCommands(new CaptureIncidentStore());

        await Assert.ThrowsAsync<ArgumentException>(() => commands.AddNoteAsync(1, "  ", Actor(), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.AddNoteAsync(1, new string('x', 20_001), Actor(), CancellationToken.None));
    }

    private static FiberIncidentCommands CreateCommands(CaptureIncidentStore store, StubNetworkProvider provider) =>
        new(store, provider, new StubDirectoryStore());

    private static CreateFiberIncidentInput ValidInput() => new(
        new DateTimeOffset(2026, 12, 15, 9, 0, 0, TimeSpan.FromHours(-6)),
        "North Substation",
        "River Crossing",
        "SPL-100",
        "SPL-220",
        "NOC Operator",
        "501-555-0101",
        null,
        [3],
        [new InitialIncidentCrewGroupInput(4, 2, ["Lead 7", "Lead 8"], "Crew Lead", "501-555-0199", "crewlead@example.com")]);

    private static AuthenticatedUser Actor() => TestIdentity.User(5, "operator", "analyst", [], [], []);

    private sealed class StubNetworkProvider(FiberNetworkResult<FiberNetworkRoute> result) : IFiberNetworkProvider
    {
        public int TraceCalls { get; private set; }
        public FiberRouteQuery? LastQuery { get; private set; }
        public Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteAsync(FiberRouteQuery query, CancellationToken cancellationToken)
        {
            TraceCalls++;
            LastQuery = query;
            return Task.FromResult(result);
        }
        public Task<FiberNetworkResult<FiberNetworkLayer>> GetLayerAsync(FiberNetworkBounds bounds, CancellationToken cancellationToken) =>
            Task.FromResult(FiberNetworkResult<FiberNetworkLayer>.Failed(FiberNetworkFailure.Unavailable, "fixture_no_layer"));
        public IReadOnlyList<FiberNetworkLinkStatus> GetLinkStatuses() => [];
    }

    private sealed class CaptureIncidentStore : IFiberIncidentStore
    {
        public int CreateCount { get; private set; }
        public int AddCircuitsCount { get; private set; }
        public FiberIncident? Incident { get; private set; }
        public IncidentRouteSnapshot? Route { get; private set; }
        public IReadOnlyList<IncidentCircuitSnapshot> Circuits { get; private set; } = [];
        public IReadOnlyList<IncidentCircuitSnapshot> AddedCircuits { get; private set; } = [];
        public IReadOnlyList<IncidentCrewGroup> CrewGroups { get; private set; } = [];
        public IReadOnlyList<IncidentCompany> Companies { get; init; } = [];
        public IReadOnlyList<IncidentCrewType> CrewTypes { get; init; } =
        [
            new IncidentCrewType(4, 3, "FiberCo", "Splicing", DateTime.UnixEpoch, null, DateTime.UnixEpoch, null),
        ];
        public IncidentCrewType? SavedCrewType { get; private set; }
        public (string? LeadName, string? Phone, string? Email)? LastCrewGroupContact { get; private set; }

        public Task<FiberIncidentDetail?> GetAsync(int incidentId, CancellationToken cancellationToken) =>
            Task.FromResult<FiberIncidentDetail?>(null);

        public Task<IReadOnlyList<FiberIncidentBoardRecord>> GetActiveBoardAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<FiberIncidentBoardRecord>>([]);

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

        public Task<IncidentCrewType> CreateCrewTypeAsync(IncidentCrewType crewType, AuthenticatedUser actor, CancellationToken cancellationToken)
        {
            var created = crewType with
            {
                CompanyName = Companies.FirstOrDefault(company => company.Id == crewType.CompanyId)?.Name ?? crewType.CompanyName,
            };
            SavedCrewType = created;
            return Task.FromResult(created);
        }

        public Task<IncidentCrewType> UpdateCrewTypeAsync(IncidentCrewType crewType, AuthenticatedUser actor, CancellationToken cancellationToken)
        {
            SavedCrewType = crewType;
            return Task.FromResult(crewType);
        }

        public Task DeleteCrewTypeAsync(int crewTypeId, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<FiberIncidentDetail> AssignCrewGroupAsync(int incidentId, int crewTypeId, int crewCount, IReadOnlyList<string> leadNames, string? leadName, string? phone, string? email, AuthenticatedUser actor, CancellationToken cancellationToken)
        {
            LastCrewGroupContact = (leadName, phone, email);
            return Task.FromException<FiberIncidentDetail>(new NotImplementedException());
        }

        public Task<FiberIncidentDetail> UpdateCrewGroupAsync(int incidentId, int crewGroupId, int crewCount, IReadOnlyList<string> leadNames, string? leadName, string? phone, string? email, AuthenticatedUser actor, CancellationToken cancellationToken)
        {
            LastCrewGroupContact = (leadName, phone, email);
            return Task.FromException<FiberIncidentDetail>(new NotImplementedException());
        }

        public Task<FiberIncidentDetail> UpdateCrewGroupMilestoneAsync(int incidentId, int crewGroupId, string milestone, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<FiberIncidentDetail> AddCircuitsAsync(int incidentId, IReadOnlyList<IncidentCircuitSnapshot> circuits, AuthenticatedUser actor, CancellationToken cancellationToken)
        {
            AddCircuitsCount++;
            AddedCircuits = circuits;
            var incident = new FiberIncident(incidentId, "ACTIVE", DateTime.UnixEpoch, "A", "Z", "S1", "S2",
                "NOC", null, null, "PENDING", null, null, null, null, null, DateTime.UnixEpoch, actor.Id,
                DateTime.UnixEpoch, null, null);
            return Task.FromResult(new FiberIncidentDetail(incident, [], [], [], [], circuits, [], []));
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
            Task.FromResult<IncidentArtifact?>(null);

        public Task<FiberIncidentDetail> CloseIncidentAsync(int incidentId, DateTime expectedUpdatedAtUtc, bool confirmUnrestored, string? closureReason, string closureBrief, DateTime closedAtUtc, IncidentArtifact artifact, AuthenticatedUser actor, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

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
            Incident = incident;
            Route = initialRoute;
            Circuits = circuits;
            CrewGroups = initialCrewGroups;
            return Task.FromResult(new FiberIncidentDetail(incident, [initialRoute], [], [], [], circuits, initialCrewGroups, []));
        }
    }

    private sealed class StubDirectoryStore : ISettingsReferenceDirectoryStore
    {
        public IReadOnlyList<NetworkOrderCircuitEntry> NetworkOrders { get; init; } =
            [new NetworkOrderCircuitEntry(3, "North Substation", "River Crossing", "NO-22", "FiberCo", [], 0)];
        public Task<IReadOnlyList<NetworkOrderCircuitEntry>> GetNetworkOrdersAsync(CancellationToken cancellationToken) =>
            Task.FromResult(NetworkOrders);
        public Task<IReadOnlyList<FiberEmailContactEntry>> GetFiberAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<FiberEmailContactEntry>>([]);
        public Task<IReadOnlyList<FiberEmailContactEntry>> ReplaceFiberAsync(IReadOnlyList<FiberEmailContactValue> contacts, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotImplementedException();
        public Task<IReadOnlyList<OnpageEmailContactEntry>> GetOnpageAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<OnpageEmailContactEntry>>([]);
        public Task<IReadOnlyList<OnpageEmailContactEntry>> ReplaceOnpageAsync(IReadOnlyList<OnpageEmailContactValue> contacts, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotImplementedException();
        public Task<IReadOnlyList<NetworkOrderCircuitEntry>> ReplaceNetworkOrdersAsync(IReadOnlyList<NetworkOrderCircuitValue> records, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotImplementedException();
    }
}
