using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed partial class SqliteFiberIncidentStore
{
    public async Task<IReadOnlyList<IncidentCommunicationDetail>> GetCommunicationsAsync(
        int incidentId,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        var communications = new List<IncidentCommunication>();
        await using (var query = connection.CreateCommand())
        {
            query.CommandText = $"{CommunicationSelect} WHERE incident_id = $incident_id ORDER BY created_at_utc DESC, id DESC";
            Add(query, "$incident_id", incidentId);
            await using var reader = await query.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken)) communications.Add(ReadCommunication(reader));
        }
        var deliveries = await ReadCommunicationDeliveriesAsync(connection, null, incidentId, null, cancellationToken);
        var byCommunication = deliveries.GroupBy(delivery => delivery.CommunicationId)
            .ToDictionary(group => group.Key, group => (IReadOnlyList<IncidentCommunicationDelivery>)group.ToArray());
        return communications.Select(communication => new IncidentCommunicationDetail(
            communication, byCommunication.GetValueOrDefault(communication.Id) ?? [])).ToArray();
    }

    public async Task<IncidentCommunicationDetail?> GetCommunicationAsync(
        int incidentId,
        int communicationId,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        IncidentCommunication? communication;
        await using (var query = connection.CreateCommand())
        {
            query.CommandText = $"{CommunicationSelect} WHERE incident_id = $incident_id AND id = $communication_id";
            Add(query, "$incident_id", incidentId);
            Add(query, "$communication_id", communicationId);
            await using var reader = await query.ExecuteReaderAsync(cancellationToken);
            communication = await reader.ReadAsync(cancellationToken) ? ReadCommunication(reader) : null;
        }
        if (communication is null) return null;
        var deliveries = await ReadCommunicationDeliveriesAsync(connection, null, incidentId, communicationId, cancellationToken);
        return new IncidentCommunicationDetail(communication, deliveries);
    }

    public async Task<IncidentCommunicationDetail> CreateCommunicationAsync(
        IncidentCommunication communication,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, communication.IncidentId, cancellationToken);
        var now = DateTime.UtcNow;
        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO fiber_incident_communications
                    (incident_id, created_by, created_at_utc, updated_at_utc, subject, body, recipient_snapshot_json, state)
                VALUES ($incident_id, $created_by, $created_at, $updated_at, $subject, $body, $recipients, 'DRAFT')
                """;
            Add(insert, "$incident_id", communication.IncidentId);
            Add(insert, "$created_by", actor.Id);
            Add(insert, "$created_at", Format(now));
            Add(insert, "$updated_at", Format(now));
            Add(insert, "$subject", communication.Subject);
            Add(insert, "$body", communication.Body);
            Add(insert, "$recipients", communication.RecipientSnapshotJson);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        var communicationId = checked((int)(long)await LastInsertIdAsync(connection, transaction, cancellationToken));
        await InsertCommunicationTimelineAsync(connection, transaction, communication.IncidentId, communicationId,
            "COMMUNICATION_OUTCOME", "Incident update draft created.", actor, cancellationToken);
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_communication_created",
            new { incident_id = communication.IncidentId, communication_id = communicationId, outcome = "draft_created" }, cancellationToken);
        var saved = await ReadCommunicationDetailAsync(connection, transaction, communication.IncidentId, communicationId, cancellationToken)
            ?? throw new InvalidOperationException("The incident communication draft could not be reloaded.");
        transaction.Commit();
        return saved;
    }

    public async Task<IncidentCommunicationDetail> UpdateCommunicationAsync(
        int incidentId,
        IncidentCommunication communication,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);
        var existing = await ReadCommunicationDetailAsync(connection, transaction, incidentId, communication.Id, cancellationToken)
            ?? throw new KeyNotFoundException("Incident communication not found.");
        if (existing.Communication.State is "SENDING" or "SENT")
        {
            throw new InvalidOperationException("A sending or sent communication cannot be edited.");
        }
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE fiber_incident_communications
                SET updated_at_utc = $updated_at, subject = $subject, body = $body,
                    recipient_snapshot_json = $recipients, state = 'DRAFT'
                WHERE id = $communication_id AND incident_id = $incident_id
                """;
            Add(update, "$updated_at", Format(DateTime.UtcNow));
            Add(update, "$subject", communication.Subject);
            Add(update, "$body", communication.Body);
            Add(update, "$recipients", communication.RecipientSnapshotJson);
            Add(update, "$communication_id", communication.Id);
            Add(update, "$incident_id", incidentId);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }
        await InsertCommunicationTimelineAsync(connection, transaction, incidentId, communication.Id,
            "COMMUNICATION_OUTCOME", "Incident update draft edited.", actor, cancellationToken);
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_communication_updated",
            new { incident_id = incidentId, communication_id = communication.Id, outcome = "draft_updated" }, cancellationToken);
        var saved = await ReadCommunicationDetailAsync(connection, transaction, incidentId, communication.Id, cancellationToken)
            ?? throw new InvalidOperationException("The updated incident communication could not be reloaded.");
        transaction.Commit();
        return saved;
    }

    public async Task<IReadOnlyList<IncidentCommunicationDelivery>> BeginCommunicationSendAsync(
        int incidentId,
        int communicationId,
        IReadOnlyList<IncidentCommunicationDelivery> deliveries,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        if (deliveries.Count == 0) throw new ArgumentException("At least one delivery group is required.");
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);
        var communication = await ReadCommunicationDetailAsync(connection, transaction, incidentId, communicationId, cancellationToken)
            ?? throw new KeyNotFoundException("Incident communication not found.");
        if (communication.Communication.State is "SENDING" or "SENT")
        {
            throw new InvalidOperationException("The communication is already sending or has been sent.");
        }
        var inserted = new List<IncidentCommunicationDelivery>(deliveries.Count);
        foreach (var delivery in deliveries)
        {
            await using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO fiber_incident_communication_deliveries
                    (communication_id, company, recipient_snapshot_json, operational_email_id, delivery_id, status, sent_at_utc, failure_detail)
                VALUES ($communication_id, $company, $recipients, NULL, NULL, 'PENDING', NULL, NULL)
                """;
            Add(insert, "$communication_id", communicationId);
            Add(insert, "$company", delivery.Company);
            Add(insert, "$recipients", delivery.RecipientSnapshotJson);
            await insert.ExecuteNonQueryAsync(cancellationToken);
            var id = checked((int)(long)await LastInsertIdAsync(connection, transaction, cancellationToken));
            inserted.Add(delivery with { Id = id, CommunicationId = communicationId, Status = "PENDING" });
        }
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = "UPDATE fiber_incident_communications SET state = 'SENDING', updated_at_utc = $updated_at WHERE id = $id AND incident_id = $incident_id";
            Add(update, "$updated_at", Format(DateTime.UtcNow));
            Add(update, "$id", communicationId);
            Add(update, "$incident_id", incidentId);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }
        await InsertCommunicationTimelineAsync(connection, transaction, incidentId, communicationId,
            "COMMUNICATION_OUTCOME", "Incident update delivery attempt started.", actor, cancellationToken);
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_communication_send_started",
            new { incident_id = incidentId, communication_id = communicationId, delivery_count = inserted.Count, outcome = "sending" }, cancellationToken);
        transaction.Commit();
        return inserted;
    }

    public async Task<IncidentCommunicationDetail> CompleteCommunicationDeliveryAsync(
        int incidentId,
        int communicationId,
        int communicationDeliveryId,
        string status,
        int? operationalEmailId,
        int? deliveryId,
        DateTime? sentAtUtc,
        string? failureDetail,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        if (status is not ("SENT" or "FAILED")) throw new ArgumentException("Delivery status must be SENT or FAILED.");
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        if (await ScalarLongAsync(connection, transaction,
                "SELECT count(*) FROM fiber_incident_communications WHERE id = $communication_id AND incident_id = $incident_id",
                ("$communication_id", communicationId), ("$incident_id", incidentId), cancellationToken) == 0)
        {
            throw new KeyNotFoundException("Incident communication not found.");
        }
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE fiber_incident_communication_deliveries
                SET status = $status, operational_email_id = $email_id, delivery_id = $delivery_id,
                    sent_at_utc = $sent_at, failure_detail = $failure_detail
                WHERE id = $id AND communication_id = $communication_id AND status = 'PENDING'
                """;
            Add(update, "$status", status);
            Add(update, "$email_id", operationalEmailId);
            Add(update, "$delivery_id", deliveryId);
            Add(update, "$sent_at", sentAtUtc is { } sent ? Format(sent) : null);
            Add(update, "$failure_detail", failureDetail is null ? null : SanitizeFailure(failureDetail));
            Add(update, "$id", communicationDeliveryId);
            Add(update, "$communication_id", communicationId);
            if (await update.ExecuteNonQueryAsync(cancellationToken) == 0)
            {
                throw new KeyNotFoundException("Pending incident communication delivery not found.");
            }
        }

        var latestStatuses = new List<string>();
        await using (var query = connection.CreateCommand())
        {
            query.Transaction = transaction;
            query.CommandText = """
                SELECT d.status
                FROM fiber_incident_communication_deliveries AS d
                WHERE d.communication_id = $communication_id
                  AND d.id = (
                    SELECT max(previous.id) FROM fiber_incident_communication_deliveries AS previous
                    WHERE previous.communication_id = d.communication_id
                      AND coalesce(previous.company, '') = coalesce(d.company, ''))
                ORDER BY d.id
                """;
            Add(query, "$communication_id", communicationId);
            await using var reader = await query.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken)) latestStatuses.Add(reader.GetString(0));
        }
        var aggregate = latestStatuses.Any(value => value == "PENDING") ? "SENDING"
            : latestStatuses.All(value => value == "SENT") ? "SENT"
                : latestStatuses.Any(value => value == "SENT") ? "PARTIAL" : "FAILED";
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = "UPDATE fiber_incident_communications SET state = $state, updated_at_utc = $updated_at WHERE id = $id";
            Add(update, "$state", aggregate);
            Add(update, "$updated_at", Format(DateTime.UtcNow));
            Add(update, "$id", communicationId);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }
        await InsertCommunicationTimelineAsync(connection, transaction, incidentId, communicationId,
            "COMMUNICATION_OUTCOME", status == "SENT" ? "Incident update delivery sent." : "Incident update delivery failed.",
            actor, cancellationToken);
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_communication_delivery_completed",
            new { incident_id = incidentId, communication_id = communicationId, outcome = status.ToLowerInvariant() }, cancellationToken);
        var saved = await ReadCommunicationDetailAsync(connection, transaction, incidentId, communicationId, cancellationToken)
            ?? throw new InvalidOperationException("The incident communication delivery could not be reloaded.");
        transaction.Commit();
        return saved;
    }

    private const string CommunicationSelect = """
        SELECT id, incident_id, created_by, created_at_utc, updated_at_utc, subject, body, recipient_snapshot_json, state
        FROM fiber_incident_communications
        """;

    private static IncidentCommunication ReadCommunication(SqliteDataReader reader) => new(
        reader.GetInt32(0), reader.GetInt32(1), reader.GetInt32(2), ParseDate(reader.GetString(3)),
        ParseDate(reader.GetString(4)), reader.GetString(5), reader.GetString(6), reader.GetString(7), reader.GetString(8));

    private static async Task<IncidentCommunicationDetail?> ReadCommunicationDetailAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int incidentId,
        int communicationId,
        CancellationToken cancellationToken)
    {
        IncidentCommunication? communication;
        await using (var query = connection.CreateCommand())
        {
            query.Transaction = transaction;
            query.CommandText = $"{CommunicationSelect} WHERE incident_id = $incident_id AND id = $communication_id";
            Add(query, "$incident_id", incidentId);
            Add(query, "$communication_id", communicationId);
            await using var reader = await query.ExecuteReaderAsync(cancellationToken);
            communication = await reader.ReadAsync(cancellationToken) ? ReadCommunication(reader) : null;
        }
        if (communication is null) return null;
        var deliveries = await ReadCommunicationDeliveriesAsync(connection, transaction, incidentId, communicationId, cancellationToken);
        return new IncidentCommunicationDetail(communication, deliveries);
    }

    private static async Task<IReadOnlyList<IncidentCommunicationDelivery>> ReadCommunicationDeliveriesAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int incidentId,
        int? communicationId,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = communicationId is null
            ? """
              SELECT d.id, d.communication_id, d.company, d.recipient_snapshot_json, d.operational_email_id,
                     d.delivery_id, d.status, d.sent_at_utc, d.failure_detail
              FROM fiber_incident_communication_deliveries AS d
              JOIN fiber_incident_communications AS c ON c.id = d.communication_id
              WHERE c.incident_id = $incident_id ORDER BY d.id
              """
            : """
              SELECT d.id, d.communication_id, d.company, d.recipient_snapshot_json, d.operational_email_id,
                     d.delivery_id, d.status, d.sent_at_utc, d.failure_detail
              FROM fiber_incident_communication_deliveries AS d
              JOIN fiber_incident_communications AS c ON c.id = d.communication_id
              WHERE c.incident_id = $incident_id AND c.id = $communication_id ORDER BY d.id
              """;
        Add(query, "$incident_id", incidentId);
        if (communicationId is not null) Add(query, "$communication_id", communicationId.Value);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        var deliveries = new List<IncidentCommunicationDelivery>();
        while (await reader.ReadAsync(cancellationToken))
        {
            deliveries.Add(new IncidentCommunicationDelivery(
                reader.GetInt32(0), reader.GetInt32(1), ReadNullableString(reader, 2), reader.GetString(3),
                ReadNullableInt(reader, 4), ReadNullableInt(reader, 5), reader.GetString(6), ReadNullableDate(reader, 7),
                ReadNullableString(reader, 8)));
        }
        return deliveries;
    }

    private static async Task InsertCommunicationTimelineAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int incidentId,
        int communicationId,
        string eventType,
        string body,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;
        await using (var updateIncident = connection.CreateCommand())
        {
            updateIncident.Transaction = transaction;
            updateIncident.CommandText = "UPDATE fiber_incidents SET updated_at_utc = $updated_at WHERE id = $incident_id";
            Add(updateIncident, "$updated_at", Format(now));
            Add(updateIncident, "$incident_id", incidentId);
            await updateIncident.ExecuteNonQueryAsync(cancellationToken);
        }
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO fiber_incident_timeline
                (incident_id, event_type, body, event_at_utc, recorded_at_utc, actor_user_id, actor_display_name,
                 crew_assignment_id, section_id, communication_id, route_snapshot_id, range_start_splice_id, range_end_splice_id)
            VALUES ($incident_id, $event_type, $body, $event_at, $recorded_at, $actor_id, $actor_name,
                    NULL, NULL, $communication_id, NULL, NULL, NULL)
            """;
        Add(insert, "$incident_id", incidentId);
        Add(insert, "$event_type", eventType);
        Add(insert, "$body", body);
        Add(insert, "$event_at", Format(now));
        Add(insert, "$recorded_at", Format(now));
        Add(insert, "$actor_id", actor.Id);
        Add(insert, "$actor_name", actor.Username);
        Add(insert, "$communication_id", communicationId);
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    private static string SanitizeFailure(string value)
    {
        var normalized = new string(value.Where(character => !char.IsControl(character)).ToArray()).Trim();
        return normalized.Length <= 1_000 ? normalized : normalized[..1_000];
    }
}
