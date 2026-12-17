using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed partial class SqliteFiberIncidentStore
{
    public async Task<IReadOnlyList<IncidentCrewIdentity>> GetCrewIdentitiesAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, crew_type, company_name, crew_name, lead_name, email, phone, created_at_utc, created_by, updated_at_utc
            FROM fiber_incident_crew_identities
            ORDER BY crew_type, company_name, crew_name, id
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var crews = new List<IncidentCrewIdentity>();
        while (await reader.ReadAsync(cancellationToken)) crews.Add(ReadCrewIdentity(reader));
        return crews;
    }

    public async Task<IncidentCrewIdentity> CreateCrewIdentityAsync(
        IncidentCrewIdentity crew,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var now = DateTime.UtcNow;
        var created = crew with { CreatedAtUtc = now, CreatedBy = actor.Id, UpdatedAtUtc = now };
        var crewId = await InsertCrewIdentityAsync(connection, transaction, created, cancellationToken);
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_crew_identity_created",
            new { crew_identity_id = crewId, outcome = "created" }, cancellationToken);
        var saved = await ReadCrewIdentityAsync(connection, transaction, crewId, cancellationToken)
            ?? throw new InvalidOperationException("The newly created crew identity could not be reloaded.");
        transaction.Commit();
        return saved;
    }

    public async Task<IncidentCrewIdentity> UpdateCrewIdentityAsync(
        IncidentCrewIdentity crew,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await using var update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText = """
            UPDATE fiber_incident_crew_identities
            SET crew_type = $crew_type, company_name = $company, crew_name = $crew_name, lead_name = $lead_name,
                email = $email, phone = $phone, updated_at_utc = $updated_at
            WHERE id = $id
            """;
        Add(update, "$id", crew.Id);
        Add(update, "$crew_type", crew.CrewType);
        Add(update, "$company", crew.CompanyName);
        Add(update, "$crew_name", crew.CrewName);
        Add(update, "$lead_name", crew.LeadName);
        Add(update, "$email", crew.Email);
        Add(update, "$phone", crew.Phone);
        Add(update, "$updated_at", Format(DateTime.UtcNow));
        if (await update.ExecuteNonQueryAsync(cancellationToken) == 0)
        {
            throw new KeyNotFoundException("Crew not found.");
        }
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_crew_identity_updated",
            new { crew_identity_id = crew.Id, outcome = "updated" }, cancellationToken);
        var saved = await ReadCrewIdentityAsync(connection, transaction, crew.Id, cancellationToken)
            ?? throw new InvalidOperationException("The updated crew identity could not be reloaded.");
        transaction.Commit();
        return saved;
    }

    public async Task DeleteCrewIdentityAsync(int crewIdentityId, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        if (await ScalarLongAsync(connection, transaction,
                "SELECT count(*) FROM fiber_incident_crews WHERE crew_identity_id = $id",
                ("$id", crewIdentityId), cancellationToken) > 0)
        {
            throw new InvalidOperationException("This crew has been assigned to an incident, so it is kept for that incident's record.");
        }
        await using var delete = connection.CreateCommand();
        delete.Transaction = transaction;
        delete.CommandText = "DELETE FROM fiber_incident_crew_identities WHERE id = $id";
        Add(delete, "$id", crewIdentityId);
        if (await delete.ExecuteNonQueryAsync(cancellationToken) == 0)
        {
            throw new KeyNotFoundException("Crew not found.");
        }
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_crew_identity_deleted",
            new { crew_identity_id = crewIdentityId, outcome = "deleted" }, cancellationToken);
        transaction.Commit();
    }

    public async Task<IReadOnlyList<ActiveCrewAssignment>> GetActiveCrewAssignmentsAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT c.crew_identity_id, i.id, i.a_location, i.z_location,
                CASE WHEN c.work_completed_at_utc IS NOT NULL THEN 'WORK_COMPLETED'
                     WHEN c.work_started_at_utc IS NOT NULL THEN 'WORK_STARTED'
                     WHEN c.on_site_at_utc IS NOT NULL THEN 'ON_SITE'
                     WHEN c.dispatched_at_utc IS NOT NULL THEN 'DISPATCHED'
                     ELSE 'ASSIGNED' END
            FROM fiber_incident_crews c
            JOIN fiber_incidents i ON i.id = c.incident_id
            WHERE i.status = 'ACTIVE'
              AND c.id = (SELECT max(latest.id) FROM fiber_incident_crews latest WHERE latest.crew_identity_id = c.crew_identity_id)
            ORDER BY c.crew_identity_id
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var assignments = new List<ActiveCrewAssignment>();
        while (await reader.ReadAsync(cancellationToken))
        {
            assignments.Add(new ActiveCrewAssignment(
                reader.GetInt32(0), reader.GetInt32(1), reader.GetString(2), reader.GetString(3), reader.GetString(4)));
        }
        return assignments;
    }

    public async Task<FiberIncidentDetail> AssignCrewAsync(
        int incidentId,
        int crewIdentityId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);
        var crew = await ReadCrewIdentityAsync(connection, transaction, crewIdentityId, cancellationToken)
            ?? throw new KeyNotFoundException("Crew identity not found.");
        if (await ScalarLongAsync(connection, transaction, """
                SELECT count(*) FROM fiber_incident_crews AS c
                JOIN fiber_incidents AS i ON i.id = c.incident_id
                WHERE c.crew_identity_id = $crew_id AND i.status = 'ACTIVE' AND c.work_completed_at_utc IS NULL
                """, ("$crew_id", crewIdentityId), cancellationToken) > 0)
        {
            throw new InvalidOperationException("This crew already has an incomplete assignment on an active incident.");
        }

        var now = DateTime.UtcNow;
        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO fiber_incident_crews
                    (incident_id, crew_identity_id, crew_type, company_name, crew_name, lead_name, email, phone,
                     dispatched_at_utc, on_site_at_utc, work_started_at_utc, work_completed_at_utc, created_at_utc, created_by)
                VALUES ($incident_id, $identity_id, $crew_type, $company, $crew_name, $lead_name, $email, $phone,
                        NULL, NULL, NULL, NULL, $created_at, $created_by)
                """;
            Add(insert, "$incident_id", incidentId);
            Add(insert, "$identity_id", crew.Id);
            Add(insert, "$crew_type", crew.CrewType);
            Add(insert, "$company", crew.CompanyName);
            Add(insert, "$crew_name", crew.CrewName);
            Add(insert, "$lead_name", crew.LeadName);
            Add(insert, "$email", crew.Email);
            Add(insert, "$phone", crew.Phone);
            Add(insert, "$created_at", Format(now));
            Add(insert, "$created_by", actor.Id);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        var assignmentId = checked((int)(long)await LastInsertIdAsync(connection, transaction, cancellationToken));
        var detail = await CompleteMutationAsync(connection, transaction, incidentId, actor, "CREW_MILESTONE",
            "Crew assigned to incident.", now, "fiber_incident_crew_assigned", "assigned", cancellationToken,
            crewAssignmentId: assignmentId);
        transaction.Commit();
        return detail;
    }

    public async Task<FiberIncidentDetail> UpdateCrewMilestoneAsync(
        int incidentId,
        int assignmentId,
        string milestone,
        DateTime milestoneAtUtc,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);

        DateTime?[] milestones;
        await using (var query = connection.CreateCommand())
        {
            query.Transaction = transaction;
            query.CommandText = """
                SELECT dispatched_at_utc, on_site_at_utc, work_started_at_utc, work_completed_at_utc
                FROM fiber_incident_crews WHERE id = $assignment_id AND incident_id = $incident_id
                """;
            Add(query, "$assignment_id", assignmentId);
            Add(query, "$incident_id", incidentId);
            await using var reader = await query.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken)) throw new KeyNotFoundException("Crew assignment not found.");
            milestones = [ReadNullableDate(reader, 0), ReadNullableDate(reader, 1), ReadNullableDate(reader, 2), ReadNullableDate(reader, 3)];
        }

        var index = milestone switch
        {
            "DISPATCHED" => 0,
            "ON_SITE" => 1,
            "WORK_STARTED" => 2,
            "WORK_COMPLETED" => 3,
            _ => throw new ArgumentException("Unknown crew milestone."),
        };
        milestones[index] = DateTime.SpecifyKind(milestoneAtUtc, DateTimeKind.Utc);
        for (var position = 1; position < milestones.Length; position++)
        {
            if (milestones[position - 1] is { } previous && milestones[position] is { } next && previous > next)
            {
                throw new ArgumentException("Crew milestones must be recorded in nondecreasing time order.");
            }
        }

        var column = milestone switch
        {
            "DISPATCHED" => "dispatched_at_utc",
            "ON_SITE" => "on_site_at_utc",
            "WORK_STARTED" => "work_started_at_utc",
            "WORK_COMPLETED" => "work_completed_at_utc",
            _ => throw new ArgumentException("Unknown crew milestone."),
        };
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = $"UPDATE fiber_incident_crews SET {column} = $at WHERE id = $assignment_id AND incident_id = $incident_id";
            Add(update, "$at", Format(milestoneAtUtc));
            Add(update, "$assignment_id", assignmentId);
            Add(update, "$incident_id", incidentId);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }
        var detail = await CompleteMutationAsync(connection, transaction, incidentId, actor, "CREW_MILESTONE",
            $"{milestone} milestone recorded.", milestoneAtUtc, "fiber_incident_crew_milestone", "updated", cancellationToken,
            crewAssignmentId: assignmentId);
        transaction.Commit();
        return detail;
    }

    public async Task<FiberIncidentDetail> AddRouteAsync(
        int incidentId,
        IncidentRouteSnapshot route,
        FiberNetworkRoute networkRoute,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);
        if (route.Kind != "ADDITIONAL" || route.IncidentId != incidentId)
        {
            throw new ArgumentException("An additional route must belong to this incident.");
        }

        // Stored points keep the source feature ID, not the station ID the operator typed, so match the traced endpoints.
        var connectedByPoint = networkRoute.Points.Count > 0 && await ScalarLongAsync(connection, transaction, """
            SELECT count(*) FROM fiber_incident_route_points
            WHERE incident_id = $incident_id AND kind IN ('SPLICE_POINT', 'HANDHOLE')
              AND gis_feature_id IN ($start_point_id, $end_point_id)
            """, ("$incident_id", incidentId), ("$start_point_id", networkRoute.Points[0].Id),
            ("$end_point_id", networkRoute.Points[^1].Id), cancellationToken) > 0;
        var connectedBySpan = false;
        if (!connectedByPoint)
        {
            var spanIds = networkRoute.Spans.Select(span => span.Id).Distinct(StringComparer.Ordinal).ToArray();
            var parameterNames = spanIds.Select((_, index) => $"$span{index}").ToArray();
            await using var query = connection.CreateCommand();
            query.Transaction = transaction;
            query.CommandText = $"SELECT count(*) FROM fiber_incident_sections WHERE incident_id = $incident_id AND gis_span_id IN ({string.Join(",", parameterNames)})";
            Add(query, "$incident_id", incidentId);
            for (var index = 0; index < spanIds.Length; index++) Add(query, parameterNames[index], spanIds[index]);
            connectedBySpan = Convert.ToInt64(await query.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture) > 0;
        }
        if (!connectedByPoint && !connectedBySpan)
        {
            throw new ArgumentException("The additional route must connect to an existing incident splice point or span.");
        }

        var snapshot = route with { IncidentId = incidentId };
        var routeId = await InsertRouteSnapshotAsync(connection, transaction, snapshot, cancellationToken);
        foreach (var span in networkRoute.Spans.OrderBy(span => span.Sequence))
        {
            var sectionId = await FindSectionIdAsync(connection, transaction, incidentId, span.Id, cancellationToken)
                ?? await InsertSectionAsync(connection, transaction, incidentId, networkRoute.SourceRevision, span, cancellationToken);
            await InsertRouteSpanAsync(connection, transaction, routeId, sectionId, span.Sequence, cancellationToken);
        }
        foreach (var point in networkRoute.Points)
        {
            await InsertRoutePointAsync(connection, transaction, incidentId, routeId, point, networkRoute.SourceRevision, cancellationToken);
        }

        var detail = await CompleteMutationAsync(connection, transaction, incidentId, actor, "SECTION_ADDED",
            "Additional source-confirmed route added.", DateTime.UtcNow, "fiber_incident_route_added", "added", cancellationToken,
            routeSnapshotId: routeId);
        transaction.Commit();
        return detail;
    }

    public async Task<FiberIncidentDetail> RestoreRangeAsync(
        int incidentId,
        int routeSnapshotId,
        string startSpliceId,
        string endSpliceId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);
        if (await ScalarLongAsync(connection, transaction,
                "SELECT count(*) FROM fiber_incident_routes WHERE id = $route_id AND incident_id = $incident_id AND route_state = 'READY'",
                ("$route_id", routeSnapshotId), ("$incident_id", incidentId), cancellationToken) == 0)
        {
            throw new KeyNotFoundException("A confirmed route snapshot for this incident was not found.");
        }

        var startSequence = await GetSpliceSequenceAsync(connection, transaction, incidentId, routeSnapshotId, startSpliceId, cancellationToken);
        var endSequence = await GetSpliceSequenceAsync(connection, transaction, incidentId, routeSnapshotId, endSpliceId, cancellationToken);
        if (startSequence >= endSequence)
        {
            throw new ArgumentException("Range start and end splice points must be in route order.");
        }
        // The point at the start of span N has route sequence N, so a range covers spans start .. end - 1.
        var count = await ScalarLongAsync(connection, transaction, """
            SELECT count(*) FROM fiber_incident_route_spans
            WHERE route_snapshot_id = $route_id AND sequence >= $start_sequence AND sequence < $end_sequence
            """, ("$route_id", routeSnapshotId), ("$start_sequence", startSequence),
            ("$end_sequence", endSequence), cancellationToken);
        if (count == 0) throw new ArgumentException("The selected splice points do not span any route sections.");

        var now = DateTime.UtcNow;
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE fiber_incident_sections
                SET restoration_state = 'RESTORED', restored_at_utc = $restored_at, restored_by = $actor_id
                WHERE incident_id = $incident_id AND restoration_state = 'DAMAGED'
                  AND id IN (
                    SELECT incident_section_id FROM fiber_incident_route_spans
                    WHERE route_snapshot_id = $route_id AND sequence >= $start_sequence AND sequence < $end_sequence)
                """;
            Add(update, "$restored_at", Format(now));
            Add(update, "$actor_id", actor.Id);
            Add(update, "$incident_id", incidentId);
            Add(update, "$route_id", routeSnapshotId);
            Add(update, "$start_sequence", startSequence);
            Add(update, "$end_sequence", endSequence);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }

        var detail = await CompleteMutationAsync(connection, transaction, incidentId, actor, "SECTION_RESTORED",
            $"Restored {count} route section(s).", now, "fiber_incident_range_restored", "restored", cancellationToken,
            routeSnapshotId: routeSnapshotId, rangeStartSpliceId: startSpliceId, rangeEndSpliceId: endSpliceId);
        transaction.Commit();
        return detail;
    }

    public async Task<FiberIncidentDetail> AddNoteAsync(
        int incidentId,
        string body,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);
        var now = DateTime.UtcNow;
        var detail = await CompleteMutationAsync(connection, transaction, incidentId, actor, "OPERATOR_NOTE",
            body, now, "fiber_incident_note_added", "added", cancellationToken);
        transaction.Commit();
        return detail;
    }

    private static async Task<FiberIncidentDetail> CompleteMutationAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int incidentId,
        AuthenticatedUser actor,
        string eventType,
        string? body,
        DateTime eventAtUtc,
        string auditEventType,
        string outcome,
        CancellationToken cancellationToken,
        int? crewAssignmentId = null,
        int? sectionId = null,
        int? routeSnapshotId = null,
        string? rangeStartSpliceId = null,
        string? rangeEndSpliceId = null)
    {
        var recordedAt = DateTime.UtcNow;
        await using (var updateIncident = connection.CreateCommand())
        {
            updateIncident.Transaction = transaction;
            updateIncident.CommandText = "UPDATE fiber_incidents SET updated_at_utc = $updated_at WHERE id = $incident_id AND status = 'ACTIVE'";
            Add(updateIncident, "$updated_at", Format(recordedAt));
            Add(updateIncident, "$incident_id", incidentId);
            await updateIncident.ExecuteNonQueryAsync(cancellationToken);
        }
        await using (var timeline = connection.CreateCommand())
        {
            timeline.Transaction = transaction;
            timeline.CommandText = """
                INSERT INTO fiber_incident_timeline
                    (incident_id, event_type, body, event_at_utc, recorded_at_utc, actor_user_id, actor_display_name,
                     crew_assignment_id, section_id, communication_id, route_snapshot_id, range_start_splice_id, range_end_splice_id)
                VALUES ($incident_id, $event_type, $body, $event_at, $recorded_at, $actor_id, $actor_name,
                        $crew_id, $section_id, NULL, $route_id, $range_start, $range_end)
                """;
            Add(timeline, "$incident_id", incidentId);
            Add(timeline, "$event_type", eventType);
            Add(timeline, "$body", body);
            Add(timeline, "$event_at", Format(eventAtUtc));
            Add(timeline, "$recorded_at", Format(recordedAt));
            Add(timeline, "$actor_id", actor.Id);
            Add(timeline, "$actor_name", actor.Username);
            Add(timeline, "$crew_id", crewAssignmentId);
            Add(timeline, "$section_id", sectionId);
            Add(timeline, "$route_id", routeSnapshotId);
            Add(timeline, "$range_start", rangeStartSpliceId);
            Add(timeline, "$range_end", rangeEndSpliceId);
            await timeline.ExecuteNonQueryAsync(cancellationToken);
        }
        await InsertResponseAuditAsync(connection, transaction, actor, auditEventType,
            new { incident_id = incidentId, event_type = eventType, outcome }, cancellationToken);
        return await ReadDetailAsync(connection, transaction, incidentId, cancellationToken)
            ?? throw new InvalidOperationException("The changed fiber incident could not be reloaded.");
    }

    private static async Task InsertResponseAuditAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        AuthenticatedUser actor,
        string eventType,
        object detail,
        CancellationToken cancellationToken)
    {
        await using var audit = connection.CreateCommand();
        audit.Transaction = transaction;
        audit.CommandText = """
            INSERT INTO account_audit_events (actor_user_id, subject_user_id, event_type, event_detail, created_at)
            VALUES ($actor_id, NULL, $event_type, $detail, $created_at)
            """;
        Add(audit, "$actor_id", actor.Id);
        Add(audit, "$event_type", eventType);
        Add(audit, "$detail", JsonSerializer.Serialize(detail));
        Add(audit, "$created_at", Format(DateTime.UtcNow));
        await audit.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task EnsureActiveIncidentAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int incidentId,
        CancellationToken cancellationToken)
    {
        if (await ScalarLongAsync(connection, transaction,
                "SELECT count(*) FROM fiber_incidents WHERE id = $incident_id AND status = 'ACTIVE'",
                ("$incident_id", incidentId), cancellationToken) == 0)
        {
            throw new KeyNotFoundException("Active fiber incident not found.");
        }
    }

    private static async Task<IncidentCrewIdentity?> ReadCrewIdentityAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int crewIdentityId,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = """
            SELECT id, crew_type, company_name, crew_name, lead_name, email, phone, created_at_utc, created_by, updated_at_utc
            FROM fiber_incident_crew_identities WHERE id = $id
            """;
        Add(query, "$id", crewIdentityId);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadCrewIdentity(reader) : null;
    }

    private static IncidentCrewIdentity ReadCrewIdentity(SqliteDataReader reader) => new(
        reader.GetInt32(0), reader.GetString(1), ReadNullableString(reader, 2), reader.GetString(3),
        ReadNullableString(reader, 4), ReadNullableString(reader, 5), ReadNullableString(reader, 6),
        ParseDate(reader.GetString(7)), ReadNullableInt(reader, 8), ParseDate(reader.GetString(9)));

    private static async Task<int?> FindSectionIdAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int incidentId,
        string gisSpanId,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = "SELECT id FROM fiber_incident_sections WHERE incident_id = $incident_id AND gis_span_id = $span_id";
        Add(query, "$incident_id", incidentId);
        Add(query, "$span_id", gisSpanId);
        var result = await query.ExecuteScalarAsync(cancellationToken);
        return result is null or DBNull ? null : Convert.ToInt32(result, CultureInfo.InvariantCulture);
    }

    private static async Task<int> GetSpliceSequenceAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int incidentId,
        int routeSnapshotId,
        string spliceId,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = """
            SELECT sequence FROM fiber_incident_route_points
            WHERE incident_id = $incident_id AND route_snapshot_id = $route_id
              AND gis_feature_id = $splice_id AND kind IN ('SPLICE_POINT', 'HANDHOLE')
            """;
        Add(query, "$incident_id", incidentId);
        Add(query, "$route_id", routeSnapshotId);
        Add(query, "$splice_id", spliceId);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken) || reader.IsDBNull(0))
        {
            throw new ArgumentException($"Splice point '{spliceId}' is not on the selected route.");
        }
        var sequence = reader.GetInt32(0);
        if (await reader.ReadAsync(cancellationToken))
        {
            throw new ArgumentException($"Splice point '{spliceId}' is ambiguous on the selected route.");
        }
        return sequence;
    }

    private static async Task<long> ScalarLongAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        (string Name, object? Value) parameter,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        Add(command, parameter.Name, parameter.Value);
        return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
    }

    private static async Task<long> ScalarLongAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        (string Name, object? Value) first,
        (string Name, object? Value) second,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        Add(command, first.Name, first.Value);
        Add(command, second.Name, second.Value);
        return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
    }

    private static async Task<long> ScalarLongAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        (string Name, object? Value) first,
        (string Name, object? Value) second,
        (string Name, object? Value) third,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        Add(command, first.Name, first.Value);
        Add(command, second.Name, second.Value);
        Add(command, third.Name, third.Value);
        return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
    }
}
