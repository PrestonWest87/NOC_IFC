using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed partial class SqliteFiberIncidentStore
{
    public async Task<FiberIncidentDetail> AddCircuitsAsync(
        int incidentId,
        IReadOnlyList<IncidentCircuitSnapshot> circuits,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        if (incidentId <= 0) throw new ArgumentException("incidentId must be a positive integer.");
        if (circuits.Count is < 1 or > 250)
        {
            throw new ArgumentException("Select between 1 and 250 Network Order/Circuit entries.");
        }
        if (circuits.Any(circuit => circuit.SourceDirectoryId is null or <= 0))
        {
            throw new ArgumentException("Each circuit must reference a positive Network Order/Circuit row id.");
        }

        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);

        var existing = await ReadRowsAsync(connection, transaction, incidentId, """
            SELECT id, incident_id, source_directory_id, circuit_network_order_id, company, a_location, z_location, display_order
            FROM fiber_incident_circuits
            WHERE incident_id = $id
            ORDER BY display_order, id
            """,
            reader => new IncidentCircuitSnapshot(reader.GetInt32(0), reader.GetInt32(1), ReadNullableInt(reader, 2),
                reader.GetString(3), reader.GetString(4), reader.GetString(5), reader.GetString(6), reader.GetInt32(7)),
            cancellationToken);

        var accepted = new List<IncidentCircuitSnapshot>(circuits.Count);
        foreach (var circuit in circuits)
        {
            if (accepted.Any(saved => saved.SourceDirectoryId == circuit.SourceDirectoryId
                                      || SameCircuitSnapshot(saved, circuit)))
            {
                throw new ArgumentException("The selected Network Order/Circuit entries contain duplicates.");
            }
            if (existing.Any(saved => saved.SourceDirectoryId == circuit.SourceDirectoryId
                                      || SameCircuitSnapshot(saved, circuit)))
            {
                throw new InvalidOperationException("One or more selected Network Order/Circuit entries are already linked to this incident.");
            }
            accepted.Add(circuit);
        }

        var nextDisplayOrder = existing.Count == 0 ? 0 : checked(existing.Max(circuit => circuit.DisplayOrder) + 1);
        foreach (var (circuit, index) in accepted.Select((value, index) => (value, index)))
        {
            await using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO fiber_incident_circuits
                    (incident_id, source_directory_id, circuit_network_order_id, company, a_location, z_location, display_order)
                VALUES ($incident_id, $source_id, $circuit_id, $company, $a_location, $z_location, $display_order)
                """;
            Add(insert, "$incident_id", incidentId);
            Add(insert, "$source_id", circuit.SourceDirectoryId);
            Add(insert, "$circuit_id", circuit.CircuitNetworkOrderId);
            Add(insert, "$company", circuit.Company);
            Add(insert, "$a_location", circuit.ALocation);
            Add(insert, "$z_location", circuit.ZLocation);
            Add(insert, "$display_order", checked(nextDisplayOrder + index));
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        var count = accepted.Count;
        var body = count == 1
            ? "Added 1 Network Order/Circuit entry."
            : $"Added {count} Network Order/Circuit entries.";
        var detail = await CompleteMutationAsync(connection, transaction, incidentId, actor, "CIRCUITS_ADDED",
            body, DateTime.UtcNow, "fiber_incident_circuits_added", "added", cancellationToken);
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

    private static bool SameCircuitSnapshot(IncidentCircuitSnapshot left, IncidentCircuitSnapshot right) =>
        string.Equals(left.CircuitNetworkOrderId.Trim(), right.CircuitNetworkOrderId.Trim(), StringComparison.OrdinalIgnoreCase)
        && string.Equals(left.Company.Trim(), right.Company.Trim(), StringComparison.OrdinalIgnoreCase)
        && string.Equals(left.ALocation.Trim(), right.ALocation.Trim(), StringComparison.OrdinalIgnoreCase)
        && string.Equals(left.ZLocation.Trim(), right.ZLocation.Trim(), StringComparison.OrdinalIgnoreCase);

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
