using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Integrations.FiberIncidents;
using NocIfc.Infrastructure.Persistence.Sqlite;
using NocIfc.Tests;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteFiberIncidentStoreTests
{
    [Fact]
    public async Task CreatePersistsIncidentSnapshotsTimelineAndAuditAtomically()
    {
        var path = Path.Combine(Path.GetTempPath(), $"fiber-incident-{Guid.NewGuid():N}.sqlite");
        using (File.Create(path)) { }
        try
        {
            DatabaseMigrator.Migrate(path);
            int actorId;
            using (var context = NocIfcDbContext.Create(path))
            {
                DatabaseSeeder.Seed(context, new SeedOptions("test-admin-password", null, false), NullLogger.Instance);
                actorId = context.Users.Single().Id;
            }

            var actor = TestIdentity.Admin(actorId, "admin");
            var now = new DateTime(2026, 12, 15, 20, 0, 0, DateTimeKind.Utc);
            var fixtureRoute = FiberNetworkFixtures.ConnectedRoute();
            var networkRoute = fixtureRoute with
            {
                Spans =
                [
                    fixtureRoute.Spans[0] with { MeasuredLengthM = 0 },
                    fixtureRoute.Spans[1],
                ],
            };
            var incident = new FiberIncident(0, "ACTIVE", now.AddHours(-2), "North Substation", "River Crossing",
                "SPL-100", "SPL-220", "NOC Operator", "501-555-0101", null, "READY", networkRoute.RetrievedAtUtc,
                networkRoute.SourceRevision, null, null, null, now, actorId, now, null, null);
            var route = new IncidentRouteSnapshot(0, 0, "INITIAL", networkRoute.StartSpliceId, networkRoute.EndSpliceId,
                "READY", networkRoute.RetrievedAtUtc, networkRoute.SourceRevision, networkRoute.SourceLinkId,
                networkRoute.SourceLinkName, networkRoute.TotalMeasuredLengthM);
            var circuits = new[] { new IncidentCircuitSnapshot(0, 0, 44, "NO-22", "FiberCo", "North Substation", "River Crossing", 0) };
            var store = new SqliteFiberIncidentStore(new SqliteConnectionFactory($"sqlite:///{path}"));
            var company = await store.CreateCompanyAsync(
                new IncidentCompany(0, "FiberCo", now, actorId, now, actorId, []), actor, CancellationToken.None);
            var crewType = await store.CreateCrewTypeAsync(
                new IncidentCrewType(0, company.Id, company.Name, "Splicing", now, actorId, now, actorId),
                actor, CancellationToken.None);
            var crewGroups = new[]
            {
                new IncidentCrewGroup(0, 0, crewType.Id, crewType.CompanyName, crewType.Name, 2,
                    ["Lead 7", "Lead 8"], null, null, null, null, null, now, actorId, now, actorId,
                    "Crew Lead", "501-555-0199", "crewlead@example.com"),
            };

            var saved = await store.CreateAsync(incident, circuits, crewGroups, route, networkRoute, actor, CancellationToken.None);

            Assert.True(saved.Incident.Id > 0);
            Assert.Equal("READY", saved.Incident.RouteState);
            Assert.Equal(["SPAN-101", "SPAN-102"], saved.Sections.Select(section => section.GisSpanId).ToArray());
            Assert.Null(saved.Sections[0].MeasuredLengthM);
            Assert.Equal("DAMAGED", saved.Sections[0].RestorationState);
            Assert.Equal(2, saved.RouteSpans.Count);
            Assert.Equal(4, saved.RoutePoints.Count);
            Assert.All(saved.RoutePoints, point => Assert.Equal("fixture-revision-1", point.SourceRevision));
            Assert.Equal("NO-22", Assert.Single(saved.Circuits).CircuitNetworkOrderId);
            var savedGroup = Assert.Single(saved.CrewGroups);
            Assert.Equal((2, "FiberCo", "Splicing"), (savedGroup.CrewCount, savedGroup.CompanyName, savedGroup.CrewTypeName));
            Assert.Equal(["Lead 7", "Lead 8"], savedGroup.LeadNames);
            Assert.Equal(("Crew Lead", "501-555-0199", "crewlead@example.com"),
                (savedGroup.LeadName, savedGroup.Phone, savedGroup.Email));
            Assert.Equal("INCIDENT_CREATED", Assert.Single(saved.Timeline).EventType);
            Assert.Equal(saved.Incident.Id, Assert.Single(saved.Routes).IncidentId);

            var appended = await store.AddCircuitsAsync(saved.Incident.Id,
            [
                new IncidentCircuitSnapshot(0, 0, 45, "NO-23", "FiberCo", "River Crossing", "South Feeder", 0),
                new IncidentCircuitSnapshot(0, 0, 46, "NO-24", "Carrier Two", "South Feeder", "West Site", 1),
            ], actor, CancellationToken.None);
            Assert.Equal(["NO-22", "NO-23", "NO-24"], appended.Circuits.Select(circuit => circuit.CircuitNetworkOrderId).ToArray());
            Assert.Equal([44, 45, 46], appended.Circuits.Select(circuit => circuit.SourceDirectoryId).ToArray());
            Assert.Equal([0, 1, 2], appended.Circuits.Select(circuit => circuit.DisplayOrder).ToArray());
            Assert.Equal("CIRCUITS_ADDED", appended.Timeline.Last(entry => entry.EventType == "CIRCUITS_ADDED").EventType);
            Assert.Contains("Added 2", appended.Timeline.Last(entry => entry.EventType == "CIRCUITS_ADDED").Body);
            Assert.True(appended.Incident.UpdatedAtUtc >= saved.Incident.UpdatedAtUtc);
            await Assert.ThrowsAsync<InvalidOperationException>(() => store.AddCircuitsAsync(saved.Incident.Id,
                [new IncidentCircuitSnapshot(0, 0, 45, "NO-23", "FiberCo", "River Crossing", "South Feeder", 0)],
                actor, CancellationToken.None));
            await Assert.ThrowsAsync<InvalidOperationException>(() => store.AddCircuitsAsync(saved.Incident.Id,
                [new IncidentCircuitSnapshot(0, 0, 99, "NO-23", "FiberCo", "River Crossing", "South Feeder", 0)],
                actor, CancellationToken.None));
            Assert.Equal(3, (await store.GetAsync(saved.Incident.Id, CancellationToken.None))!.Circuits.Count);
            Assert.Equal(1L, Scalar(path, "SELECT count(*) FROM account_audit_events WHERE event_type = 'fiber_incident_circuits_added'"));

            var retrieved = await store.GetAsync(saved.Incident.Id, CancellationToken.None);
            Assert.Equal(saved.Incident with { UpdatedAtUtc = appended.Incident.UpdatedAtUtc }, retrieved!.Incident);
            Assert.Equal(saved.Sections.Select(section => section.GisSpanId), retrieved.Sections.Select(section => section.GisSpanId));
            Assert.Equal(saved.RoutePoints.Select(point => point.SourceRevision), retrieved.RoutePoints.Select(point => point.SourceRevision));
            var activeBoard = await store.GetActiveBoardAsync(CancellationToken.None);
            var active = Assert.Single(activeBoard);
            Assert.Equal(saved.Incident.Id, active.Incident.Id);
            Assert.Equal(2, active.Sections.Count);
            Assert.Equal(2, Assert.Single(active.CrewGroups).CrewCount);
            Assert.Equal(1L, Scalar(path, "SELECT count(*) FROM account_audit_events WHERE event_type = 'fiber_incident_created'"));
            var auditDetail = Scalar(path, "SELECT event_detail FROM account_audit_events WHERE event_type = 'fiber_incident_created'")?.ToString();
            Assert.DoesNotContain("FiberCo", auditDetail, StringComparison.Ordinal);
            Assert.DoesNotContain("lead@fiber.example", auditDetail, StringComparison.Ordinal);

            var duplicateRoute = networkRoute with
            {
                Spans = [networkRoute.Spans[0], networkRoute.Spans[0] with { Sequence = 2 }],
            };
            var duplicateSnapshot = route with { IncidentId = 0 };
            await Assert.ThrowsAsync<ArgumentException>(() => store.CreateAsync(
                incident, circuits, crewGroups, duplicateSnapshot, duplicateRoute, actor, CancellationToken.None));

            Assert.Equal(1L, Scalar(path, "SELECT count(*) FROM fiber_incidents"));
            Assert.Equal(1L, Scalar(path, "SELECT count(*) FROM account_audit_events WHERE event_type = 'fiber_incident_created'"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task CrewGroupsRoutesRestorationAndNotesUseOrderedTransactionalHistory()
    {
        var path = Path.Combine(Path.GetTempPath(), $"fiber-response-{Guid.NewGuid():N}.sqlite");
        using (File.Create(path)) { }
        try
        {
            DatabaseMigrator.Migrate(path);
            int actorId;
            using (var context = NocIfcDbContext.Create(path))
            {
                DatabaseSeeder.Seed(context, new SeedOptions("test-admin-password", null, false), NullLogger.Instance);
                actorId = context.Users.Single().Id;
            }
            var actor = TestIdentity.Admin(actorId, "admin");
            var now = DateTime.UtcNow;
            var factory = new SqliteConnectionFactory($"sqlite:///{path}");
            var store = new SqliteFiberIncidentStore(factory);
            var route = FiberNetworkFixtures.ConnectedRoute();
            var incident = new FiberIncident(0, "ACTIVE", now.AddHours(-2), "A", "Z", "SPL-100", "SPL-220",
                "NOC", "501-555-0101", null, "READY", route.RetrievedAtUtc, route.SourceRevision, null, null, null,
                now, actorId, now, null, null);
            var snapshot = new IncidentRouteSnapshot(0, 0, "INITIAL", route.StartSpliceId, route.EndSpliceId,
                "READY", route.RetrievedAtUtc, route.SourceRevision, route.SourceLinkId, route.SourceLinkName,
                route.TotalMeasuredLengthM);
            var company = await store.CreateCompanyAsync(
                new IncidentCompany(0, "FiberCo", now, actorId, now, actorId, []), actor, CancellationToken.None);
            var splicing = await store.CreateCrewTypeAsync(
                new IncidentCrewType(0, company.Id, company.Name, "Splicing", now, actorId, now, actorId),
                actor, CancellationToken.None);
            var boring = await store.CreateCrewTypeAsync(
                new IncidentCrewType(0, company.Id, company.Name, "Boring", now, actorId, now, actorId),
                actor, CancellationToken.None);
            var initialGroup = new IncidentCrewGroup(0, 0, splicing.Id, company.Name, splicing.Name, 2,
                ["Lead 7"], null, null, null, null, null, now, actorId, now, actorId,
                "Splicing lead", "501-555-0101 ext 2", "splicing@example.com");
            var detail = await store.CreateAsync(incident, [], [initialGroup], snapshot, route, actor, CancellationToken.None);
            var incidentId = detail.Incident.Id;
            var firstGroup = Assert.Single(detail.CrewGroups);
            await Assert.ThrowsAsync<InvalidOperationException>(() => store.AssignCrewGroupAsync(
                incidentId, splicing.Id, 1, ["Duplicate"], "Duplicate lead", "501-555-0111", null,
                actor, CancellationToken.None));
            detail = await store.UpdateCrewGroupAsync(incidentId, firstGroup.Id, 3, ["Lead 7", "Lead 9"],
                "Updated Splicing lead", "501-555-0102", "updated@example.com", actor, CancellationToken.None);
            Assert.Equal((3, "Updated Splicing lead", "501-555-0102", "updated@example.com"),
                (detail.CrewGroups.Single(group => group.Id == firstGroup.Id).CrewCount,
                    detail.CrewGroups.Single(group => group.Id == firstGroup.Id).LeadName,
                    detail.CrewGroups.Single(group => group.Id == firstGroup.Id).Phone,
                    detail.CrewGroups.Single(group => group.Id == firstGroup.Id).Email));
            var groupUpdateAudit = Scalar(path,
                "SELECT event_detail FROM account_audit_events WHERE event_type = 'fiber_incident_crew_group_updated'")?.ToString();
            Assert.DoesNotContain("updated@example.com", groupUpdateAudit, StringComparison.Ordinal);
            Assert.DoesNotContain("501-555-0102", groupUpdateAudit, StringComparison.Ordinal);
            detail = await store.UpdateCrewGroupMilestoneAsync(
                incidentId, firstGroup.Id, "DISPATCHED", actor, CancellationToken.None);
            detail = await store.UpdateCrewGroupMilestoneAsync(
                incidentId, firstGroup.Id, "ON_SITE", actor, CancellationToken.None);
            detail = await store.UpdateCrewGroupMilestoneAsync(
                incidentId, firstGroup.Id, "WORK_STARTED", actor, CancellationToken.None);
            detail = await store.UpdateCrewGroupMilestoneAsync(
                incidentId, firstGroup.Id, "WORK_COMPLETED", actor, CancellationToken.None);
            Assert.NotNull(detail.CrewGroups.Single(group => group.Id == firstGroup.Id).WorkCompletedAtUtc);

            detail = await store.AssignCrewGroupAsync(incidentId, boring.Id, 1, ["Lead 8"],
                "Boring lead", "501-555-0108", "boring@example.com", actor, CancellationToken.None);
            var releasedGroup = detail.CrewGroups.Single(group => group.CrewTypeId == boring.Id);
            detail = await store.UpdateCrewGroupMilestoneAsync(
                incidentId, releasedGroup.Id, "DISPATCHED", actor, CancellationToken.None);
            detail = await store.UpdateCrewGroupMilestoneAsync(
                incidentId, releasedGroup.Id, "RELEASED", actor, CancellationToken.None);
            releasedGroup = detail.CrewGroups.Single(group => group.Id == releasedGroup.Id);
            Assert.NotNull(releasedGroup.ReleasedAtUtc);
            Assert.Null(releasedGroup.WorkCompletedAtUtc);
            await Assert.ThrowsAsync<InvalidOperationException>(() => store.UpdateCrewGroupMilestoneAsync(
                incidentId, releasedGroup.Id, "WORK_COMPLETED", actor, CancellationToken.None));
            await Assert.ThrowsAsync<InvalidOperationException>(() => store.UpdateCrewGroupAsync(
                incidentId, releasedGroup.Id, 2, ["Lead 8"], "Boring lead", "501-555-0108",
                "boring@example.com", actor, CancellationToken.None));

            var renamedCompany = await store.UpdateCompanyAsync(
                company with { Name = "FiberCo renamed" }, actor, CancellationToken.None);
            var renamedType = await store.UpdateCrewTypeAsync(
                splicing with { Name = "Splicing renamed" }, actor, CancellationToken.None);
            Assert.Equal("FiberCo renamed", renamedCompany.Name);
            Assert.Equal("Splicing renamed", renamedType.Name);
            var listedType = (await store.GetCrewTypesAsync(CancellationToken.None))
                .Single(type => type.Id == renamedType.Id);
            Assert.Equal(renamedType, listedType);
            var crewTypeAudit = Scalar(path,
                "SELECT event_detail FROM account_audit_events WHERE event_type = 'fiber_incident_crew_type_created'")?.ToString();
            var afterConfigurationEdit = await store.GetAsync(incidentId, CancellationToken.None);
            var savedSplicingGroup = afterConfigurationEdit!.CrewGroups.Single(group => group.CrewTypeId == splicing.Id);
            Assert.Equal(("FiberCo", "Splicing"), (savedSplicingGroup.CompanyName, savedSplicingGroup.CrewTypeName));
            Assert.Equal(("Updated Splicing lead", "501-555-0102", "updated@example.com"),
                (savedSplicingGroup.LeadName, savedSplicingGroup.Phone, savedSplicingGroup.Email));
            Assert.DoesNotContain("updated@example.com", crewTypeAudit, StringComparison.Ordinal);
            Assert.DoesNotContain("501-555-0102", crewTypeAudit, StringComparison.Ordinal);
            await Assert.ThrowsAsync<InvalidOperationException>(() => store.DeleteCrewTypeAsync(
                splicing.Id, actor, CancellationToken.None));

            var board = FiberIncidentBoardMetrics.Build(
                await store.GetActiveBoardAsync(CancellationToken.None), DateTime.UtcNow, []);
            Assert.Equal(4, board.Totals.AssignedCrewCount);
            Assert.Equal(4, board.Totals.DispatchedCrewCount);
            Assert.Equal(0, board.Totals.DeployedCrewCount);
            Assert.Equal(0, board.Totals.IncompleteCrewCount);
            var crewGroupAudit = Scalar(path,
                "SELECT event_detail FROM account_audit_events WHERE event_type = 'fiber_incident_crew_group_assigned'")?.ToString();
            Assert.DoesNotContain("Lead 8", crewGroupAudit, StringComparison.Ordinal);
            Assert.Contains(detail.Timeline, entry => entry.EventType == "CREW_MILESTONE"
                && entry.Body!.Contains("RELEASED", StringComparison.Ordinal));

            var extraRoute = new FiberNetworkRoute("SPL-220", "SPL-300", now, "cable", "Cable spans", "revision-2", 500,
                [new FiberNetworkSpan("SPAN-103", "South feeder", 1, "SPL-220", "SPL-300",
                    "{\"type\":\"LineString\",\"coordinates\":[[-92.25,34.77],[-92.24,34.78]]}", 500, "103", "S-7")],
                [
                    new FiberNetworkPoint("SPL-220", "SPLICE_POINT", "Splice 220", 1, "SPAN-103", "{\"type\":\"Point\",\"coordinates\":[-92.25,34.77]}"),
                    new FiberNetworkPoint("SPL-300", "SPLICE_POINT", "Splice 300", 2, "SPAN-103", "{\"type\":\"Point\",\"coordinates\":[-92.24,34.78]}"),
                ]);
            // Operators type station IDs; stored route points hold source feature IDs, so connectivity must use the traced points.
            var additional = new IncidentRouteSnapshot(0, incidentId, "ADDITIONAL", "Splice 220", "Splice 300", "READY",
                now, "revision-2", "cable", "Cable spans", 500);
            var disconnected = extraRoute with
            {
                StartSpliceId = "SPL-X",
                EndSpliceId = "SPL-Y",
                Spans = [extraRoute.Spans[0] with { Id = "SPAN-X", FromNodeId = "SPL-X", ToNodeId = "SPL-Y" }],
                Points =
                [
                    extraRoute.Points[0] with { Id = "SPL-X", Name = "Splice X" },
                    extraRoute.Points[1] with { Id = "SPL-Y", Name = "Splice Y" },
                ],
            };
            await Assert.ThrowsAsync<ArgumentException>(() => store.AddRouteAsync(incidentId,
                additional with { StartSpliceId = "SPL-X", EndSpliceId = "SPL-Y" }, disconnected, actor, CancellationToken.None));
            Assert.Equal(2, (await store.GetAsync(incidentId, CancellationToken.None))!.Sections.Count);

            detail = await store.AddRouteAsync(incidentId, additional, extraRoute, actor, CancellationToken.None);
            Assert.Equal(3, detail.Sections.Count);
            var labeled = detail.Sections.Single(section => section.GisSpanId == "SPAN-103");
            Assert.Equal(("103", "S-7"), (labeled.SpanNumber, labeled.Section));
            Assert.Null(detail.Sections.First().SpanNumber);
            Assert.Equal(2, detail.Routes.Count);
            var reloadedDetail = await store.GetAsync(incidentId, CancellationToken.None);
            var newlyAddedDamage = Assert.Single(reloadedDetail!.Sections, section => section.GisSpanId == "SPAN-103");
            Assert.Equal("DAMAGED", newlyAddedDamage.RestorationState);

            var initialRouteId = detail.Routes.Single(savedRoute => savedRoute.Kind == "INITIAL").Id;
            await Assert.ThrowsAsync<ArgumentException>(() => store.RestoreRangeAsync(
                incidentId, initialRouteId, "SPL-220", "SPL-100", actor, CancellationToken.None));
            Assert.Equal(0, (await store.GetAsync(incidentId, CancellationToken.None))!.Sections.Count(section => section.RestorationState == "RESTORED"));
            // A range that starts at the route start restores the first span, not the one after the range end.
            detail = await store.RestoreRangeAsync(
                incidentId, initialRouteId, "SPL-100", "SPL-120", actor, CancellationToken.None);
            Assert.Equal(["SPAN-101"], detail.Sections.Where(section => section.RestorationState == "RESTORED").Select(section => section.GisSpanId));
            detail = await store.RestoreRangeAsync(
                incidentId, initialRouteId, "SPL-100", "SPL-220", actor, CancellationToken.None);
            Assert.Equal(2, detail.Sections.Count(section => section.RestorationState == "RESTORED"));
            Assert.Single(detail.Sections, section => section.GisSpanId == "SPAN-103" && section.RestorationState == "DAMAGED");
            var restoredEvent = detail.Timeline.Last(item => item.EventType == "SECTION_RESTORED");
            Assert.Equal("SPL-100", restoredEvent.RangeStartSpliceId);
            Assert.Equal("SPL-220", restoredEvent.RangeEndSpliceId);

            detail = await store.AddNoteAsync(incidentId, "Carrier confirms repair window.", actor, CancellationToken.None);
            Assert.Equal("Carrier confirms repair window.", detail.Timeline.Single(item => item.EventType == "OPERATOR_NOTE").Body);

            Assert.Equal(2, detail.CrewGroups.Count);
            Assert.Single(detail.CrewGroups, group => group.CrewTypeId == boring.Id && group.ReleasedAtUtc is not null);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task ClosurePreservesUnresolvedWorkAndRetryUpdatesOnlyTheArtifact()
    {
        var path = Path.Combine(Path.GetTempPath(), $"fiber-close-{Guid.NewGuid():N}.sqlite");
        using (File.Create(path)) { }
        try
        {
            DatabaseMigrator.Migrate(path);
            int actorId;
            using (var context = NocIfcDbContext.Create(path))
            {
                DatabaseSeeder.Seed(context, new SeedOptions("test-admin-password", null, false), NullLogger.Instance);
                actorId = context.Users.Single().Id;
            }
            var actor = TestIdentity.Admin(actorId, "admin");
            var now = DateTime.UtcNow;
            var route = FiberNetworkFixtures.ConnectedRoute();
            var incident = new FiberIncident(0, "ACTIVE", now.AddHours(-2), "A", "Z", route.StartSpliceId,
                route.EndSpliceId, "NOC", "501-555-0101", null, "READY", route.RetrievedAtUtc,
                route.SourceRevision, null, null, null, now, actorId, now, null, null);
            var routeSnapshot = new IncidentRouteSnapshot(0, 0, "INITIAL", route.StartSpliceId, route.EndSpliceId,
                "READY", route.RetrievedAtUtc, route.SourceRevision, route.SourceLinkId, route.SourceLinkName,
                route.TotalMeasuredLengthM);
            var factory = new SqliteConnectionFactory($"sqlite:///{path}");
            var store = new SqliteFiberIncidentStore(factory);
            var detail = await store.CreateAsync(incident, [], [], routeSnapshot, route, actor, CancellationToken.None);
            var closureCommands = new FiberIncidentClosureCommands(store, new UnavailableArtifactWriter(), new StubNetworkProvider());
            await Assert.ThrowsAsync<InvalidOperationException>(() => closureCommands.CloseAsync(
                detail.Incident.Id, new CloseFiberIncidentInput(false, null), actor, CancellationToken.None));
            await Assert.ThrowsAsync<ArgumentException>(() => closureCommands.CloseAsync(
                detail.Incident.Id, new CloseFiberIncidentInput(true, null), actor, CancellationToken.None));

            var closure = await closureCommands.CloseAsync(
                detail.Incident.Id, new CloseFiberIncidentInput(true, "Damage remains at two spans."), actor, CancellationToken.None);
            var closed = closure.Incident;
            Assert.Equal("CLOSED", closed.Incident.Status);
            Assert.Equal("Damage remains at two spans.", closed.Incident.ClosureReason);
            Assert.Contains($"Fiber incident {detail.Incident.Id} close-out", closed.Incident.ClosureBrief, StringComparison.Ordinal);
            Assert.Equal(2, closed.Sections.Count(section => section.RestorationState == "DAMAGED"));
            await Assert.ThrowsAsync<KeyNotFoundException>(() => store.AddCircuitsAsync(detail.Incident.Id,
                [new IncidentCircuitSnapshot(0, 0, 88, "NO-88", "FiberCo", "North", "South", 0)],
                actor, CancellationToken.None));
            Assert.Empty(await store.GetActiveBoardAsync(CancellationToken.None));
            Assert.Equal(detail.Incident.Id, Assert.Single(await store.GetHistoryAsync(null, 100, CancellationToken.None)).Id);
            Assert.Equal("UNAVAILABLE", closure.Artifact.Status);

            var beforeRetry = await store.GetAsync(detail.Incident.Id, CancellationToken.None);
            var oversizedBytes = new byte[IncidentKmzWriter.MaximumBytes + 1];
            var oversized = new IncidentArtifact(0, detail.Incident.Id, "KMZ", "READY",
                "application/vnd.google-earth.kmz", "too-large.kmz", oversizedBytes, oversizedBytes.LongLength,
                "00", now, route.SourceRevision);
            await Assert.ThrowsAsync<ArgumentException>(() => store.SaveArtifactRetryAsync(
                detail.Incident.Id, oversized, actor, CancellationToken.None));
            Assert.Equal("UNAVAILABLE", (await store.GetArtifactAsync(detail.Incident.Id, CancellationToken.None))!.Status);
            var retryCommands = new FiberIncidentClosureCommands(store, new IncidentKmzWriter(), new StubNetworkProvider());
            var savedArtifact = await retryCommands.RetryKmzAsync(detail.Incident.Id, actor, CancellationToken.None);
            Assert.Equal("READY", savedArtifact.Status);
            Assert.Equal(route.SourceRevision, savedArtifact.SourceRevision);
            var afterRetry = await store.GetAsync(detail.Incident.Id, CancellationToken.None);
            Assert.Equal("CLOSED", afterRetry!.Incident.Status);
            Assert.Equal(beforeRetry!.Incident.ClosedAtUtc, afterRetry.Incident.ClosedAtUtc);
            Assert.Equal(beforeRetry.Sections.Select(section => section.RestorationState),
                afterRetry.Sections.Select(section => section.RestorationState));
            Assert.Equal(beforeRetry.Incident.UpdatedAtUtc, afterRetry.Incident.UpdatedAtUtc);

            var fullyRestored = await store.CreateAsync(incident with { Id = 0 }, [], [], routeSnapshot with { IncidentId = 0 },
                route, actor, CancellationToken.None);
            var fullRouteId = Assert.Single(fullyRestored.Routes).Id;
            fullyRestored = await store.RestoreRangeAsync(fullyRestored.Incident.Id, fullRouteId,
                "SPL-100", "SPL-220", actor, CancellationToken.None);
            Assert.All(fullyRestored.Sections, section => Assert.Equal("RESTORED", section.RestorationState));
            var completeClosure = new FiberIncidentClosureCommands(store, new IncidentKmzWriter(), new StubNetworkProvider());
            var archived = await completeClosure.CloseAsync(
                fullyRestored.Incident.Id, new CloseFiberIncidentInput(false, null), actor, CancellationToken.None);
            Assert.Equal("CLOSED", archived.Incident.Incident.Status);
            Assert.Null(archived.Incident.Incident.ClosureReason);
            Assert.Equal("READY", archived.Artifact.Status);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task RetryUsesVerifiedFixtureAndDoesNotMutateClosedIncidentSnapshot()
    {
        var path = Path.Combine(Path.GetTempPath(), $"fiber-retry-{Guid.NewGuid():N}.sqlite");
        using (File.Create(path)) { }
        try
        {
            DatabaseMigrator.Migrate(path);
            int actorId;
            using (var context = NocIfcDbContext.Create(path))
            {
                DatabaseSeeder.Seed(context, new SeedOptions("test-admin-password", null, false), NullLogger.Instance);
                actorId = context.Users.Single().Id;
            }
            var actor = TestIdentity.Admin(actorId, "admin");
            var now = DateTime.UtcNow;
            var factory = new SqliteConnectionFactory($"sqlite:///{path}");
            var store = new SqliteFiberIncidentStore(factory);
            var incident = new FiberIncident(0, "ACTIVE", now.AddHours(-1), "North", "South", "SPL-100", "SPL-220",
                "NOC", "501-555-0101", null, "PENDING", null, null, null, null, null, now, actorId, now, null, null);
            var initial = new IncidentRouteSnapshot(0, 0, "INITIAL", "SPL-100", "SPL-220", "PENDING",
                null, null, null, null, null);
            var created = await store.CreateAsync(incident, [], [], initial, null, actor, CancellationToken.None);
            var closure = new FiberIncidentClosureCommands(store, new UnavailableArtifactWriter(), new StubNetworkProvider());
            var closed = await closure.CloseAsync(created.Incident.Id, new CloseFiberIncidentInput(false, null), actor, CancellationToken.None);
            var beforeRetry = await store.GetAsync(created.Incident.Id, CancellationToken.None);
            Assert.Equal("UNAVAILABLE", closed.Artifact.Status);

            var unavailableRetry = new FiberIncidentClosureCommands(store, new IncidentKmzWriter(), new StubNetworkProvider());
            await Assert.ThrowsAsync<FiberIncidentUnavailableException>(
                () => unavailableRetry.RetryKmzAsync(created.Incident.Id, actor, CancellationToken.None));
            Assert.Equal("UNAVAILABLE", (await store.GetArtifactAsync(created.Incident.Id, CancellationToken.None))!.Status);
            Assert.Contains((await store.GetAsync(created.Incident.Id, CancellationToken.None))!.Timeline,
                entry => entry.Body == "KMZ retry unavailable; prior artifact state retained.");

            var verifiedFixture = new FixtureNetworkProvider();
            var retry = new FiberIncidentClosureCommands(store, new IncidentKmzWriter(), verifiedFixture);
            var artifact = await retry.RetryKmzAsync(created.Incident.Id, actor, CancellationToken.None);

            Assert.Equal("READY", artifact.Status);
            Assert.Equal("fixture-revision-1", artifact.SourceRevision);
            Assert.Equal(1, verifiedFixture.TraceCalls);
            var afterRetry = await store.GetAsync(created.Incident.Id, CancellationToken.None);
            Assert.Equal("CLOSED", afterRetry!.Incident.Status);
            Assert.Equal("PENDING", afterRetry.Incident.RouteState);
            Assert.Empty(afterRetry.Sections);
            Assert.Equal(beforeRetry!.Incident.UpdatedAtUtc, afterRetry.Incident.UpdatedAtUtc);
            Assert.Equal(beforeRetry.Routes.Select(route => route.Id), afterRetry.Routes.Select(route => route.Id));
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static object? Scalar(string path, string sql)
    {
        using var connection = new SqliteConnection($"Data Source={path};Mode=ReadOnly;Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    private sealed class UnavailableArtifactWriter : IFiberIncidentArtifactWriter
    {
        public IncidentArtifact BuildKmz(FiberIncidentDetail incident) =>
            new(0, incident.Incident.Id, "KMZ", "UNAVAILABLE", "application/vnd.google-earth.kmz",
                $"fiber-incident-{incident.Incident.Id}.kmz", null, null, null, DateTime.UtcNow, null);
    }

    private sealed class StubNetworkProvider : IFiberNetworkProvider
    {
        public Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteAsync(FiberRouteQuery query, CancellationToken cancellationToken) =>
            Task.FromResult(FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Unavailable, "gis_not_verified"));
        public Task<FiberNetworkResult<FiberNetworkLayer>> GetLayerAsync(FiberNetworkBounds bounds, CancellationToken cancellationToken) =>
            Task.FromResult(FiberNetworkResult<FiberNetworkLayer>.Failed(FiberNetworkFailure.Unavailable, "gis_not_verified"));
        public IReadOnlyList<FiberNetworkLinkStatus> GetLinkStatuses() => [];
    }

    private sealed class FixtureNetworkProvider : IFiberNetworkProvider
    {
        public int TraceCalls { get; private set; }
        public Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteAsync(FiberRouteQuery query, CancellationToken cancellationToken)
        {
            TraceCalls++;
            return Task.FromResult(FiberNetworkResult<FiberNetworkRoute>.Success(FiberNetworkFixtures.ConnectedRoute()));
        }
        public Task<FiberNetworkResult<FiberNetworkLayer>> GetLayerAsync(FiberNetworkBounds bounds, CancellationToken cancellationToken) =>
            Task.FromResult(FiberNetworkResult<FiberNetworkLayer>.Failed(FiberNetworkFailure.Unavailable, "fixture_no_layer"));
        public IReadOnlyList<FiberNetworkLinkStatus> GetLinkStatuses() => [];
    }
}
