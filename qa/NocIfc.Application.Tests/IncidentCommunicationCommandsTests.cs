using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Settings;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class IncidentCommunicationCommandsTests
{
    [Fact]
    public async Task DraftsPreviewCompanyScopedCircuitsAndRetryOnlyFailedDeliveryGroups()
    {
        var path = Path.Combine(Path.GetTempPath(), $"fiber-comms-{Guid.NewGuid():N}.sqlite");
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
            var actor = new AuthenticatedUser(actorId, "admin", "admin", [], [], []);
            var connectionFactory = new SqliteConnectionFactory($"sqlite:///{path}");
            var store = new SqliteFiberIncidentStore(connectionFactory);
            var now = DateTime.UtcNow;
            var incident = new FiberIncident(0, "ACTIVE", now.AddHours(-1), "North", "South", "S1", "S2",
                "NOC", "501-555-0101", null, "PENDING", null, null, null, null, null, now, actorId, now, null, null);
            var route = new IncidentRouteSnapshot(0, 0, "INITIAL", "S1", "S2", "PENDING", null, null, null, null, null);
            var circuits = new[]
            {
                new IncidentCircuitSnapshot(0, 0, 1, "NO-A", "Company A", "North", "Midpoint", 0),
                new IncidentCircuitSnapshot(0, 0, 2, "NO-B", "Company B", "Midpoint", "South", 1),
            };
            var saved = await store.CreateAsync(incident, circuits, [], route, null, actor, CancellationToken.None);
            var sender = new FakeIncidentSender();
            var commands = new IncidentCommunicationCommands(store, new StubDirectoryStore(), sender);

            var draft = await commands.CreateDraftAsync(saved.Incident.Id, actor, CancellationToken.None);
            Assert.Equal(2, draft.Previews.Count);
            Assert.Contains("NO-A", draft.Previews.Single(group => group.Company == "Company A").Body, StringComparison.Ordinal);
            Assert.DoesNotContain("NO-B", draft.Previews.Single(group => group.Company == "Company A").Body, StringComparison.Ordinal);
            var manyRecipients = Enumerable.Range(1, 101).Select(index => $"user{index}@example.com").ToArray();

            draft = await commands.UpdateDraftAsync(saved.Incident.Id, draft.Communication.Id,
                new IncidentCommunicationUpdateInput("Fiber incident update", "Repair work is underway.\nThe restoration team is on site.",
                [
                    new IncidentCommunicationRecipientGroupInput("Company A", manyRecipients),
                    new IncidentCommunicationRecipientGroupInput("Company B", ["b@example.com"]),
                ]), actor, CancellationToken.None);
            var companyA = draft.Previews.Single(group => group.Company == "Company A");
            Assert.Equal(101, companyA.Recipients.Count);
            Assert.Contains("NO-A", companyA.Body, StringComparison.Ordinal);
            Assert.DoesNotContain("NO-B", companyA.Body, StringComparison.Ordinal);

            var partial = await commands.SendAsync(saved.Incident.Id, draft.Communication.Id, actor, CancellationToken.None);
            Assert.Equal("PARTIAL", partial.Communication.State);
            Assert.Equal(2, sender.Calls.Count);
            Assert.All(sender.Calls, input => Assert.Equal("fiber_incident_update", input.TemplateKey));
            var groupAInput = sender.Calls.Single(call => call.To!.StartsWith("user1@", StringComparison.Ordinal));
            Assert.Equal(101, groupAInput.To!.Split(", ").Length);
            Assert.Contains("NO-A", groupAInput.Body, StringComparison.Ordinal);
            Assert.DoesNotContain("NO-B", groupAInput.Body, StringComparison.Ordinal);
            Assert.Contains("NO-B", sender.Calls.Single(call => call.To == "b@example.com").Body, StringComparison.Ordinal);
            Assert.Equal("FAILED", partial.Deliveries.Single(delivery => delivery.Company == "Company B").Status);
            Assert.DoesNotContain("a@example.com", partial.Deliveries.Single(delivery => delivery.Company == "Company B").FailureDetail, StringComparison.Ordinal);

            var sent = await commands.SendAsync(saved.Incident.Id, draft.Communication.Id, actor, CancellationToken.None);
            Assert.Equal("SENT", sent.Communication.State);
            Assert.Equal(3, sender.Calls.Count);
            Assert.Equal("b@example.com", sender.Calls[^1].To);
            Assert.Equal(3, sent.Deliveries.Count);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private sealed class FakeIncidentSender : IIncidentOperationalEmailSender
    {
        public List<NocIfc.Application.Features.OperationalEmail.OperationalEmailSendInput> Calls { get; } = [];

        public Task<IncidentEmailDeliveryResult> SendAsync(
            NocIfc.Application.Features.OperationalEmail.OperationalEmailSendInput input,
            int actorUserId,
            CancellationToken cancellationToken)
        {
            Calls.Add(input);
            var failed = input.To == "b@example.com" && Calls.Count == 2;
            return Task.FromResult(new IncidentEmailDeliveryResult(
                failed ? "FAILED" : "SENT",
                100 + Calls.Count,
                200 + Calls.Count,
                failed ? null : DateTime.UtcNow,
                failed ? "recipient b@example.com failed" : null));
        }
    }

    private sealed class StubDirectoryStore : ISettingsReferenceDirectoryStore
    {
        public Task<IReadOnlyList<FiberEmailContactEntry>> GetFiberAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<FiberEmailContactEntry>>(
            [
                new FiberEmailContactEntry(1, "A Contact", "Company A", "a@example.com", null, 0),
                new FiberEmailContactEntry(2, "B Contact", "Company B", "b@example.com", null, 1),
            ]);
        public Task<IReadOnlyList<FiberEmailContactEntry>> ReplaceFiberAsync(IReadOnlyList<FiberEmailContactValue> contacts, int actorUserId, CancellationToken cancellationToken) => throw new NotImplementedException();
        public Task<IReadOnlyList<OnpageEmailContactEntry>> GetOnpageAsync(CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<OnpageEmailContactEntry>>([]);
        public Task<IReadOnlyList<OnpageEmailContactEntry>> ReplaceOnpageAsync(IReadOnlyList<OnpageEmailContactValue> contacts, int actorUserId, CancellationToken cancellationToken) => throw new NotImplementedException();
        public Task<IReadOnlyList<NetworkOrderCircuitEntry>> GetNetworkOrdersAsync(CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<NetworkOrderCircuitEntry>>([]);
        public Task<IReadOnlyList<NetworkOrderCircuitEntry>> ReplaceNetworkOrdersAsync(IReadOnlyList<NetworkOrderCircuitValue> records, int actorUserId, CancellationToken cancellationToken) => throw new NotImplementedException();
    }
}
