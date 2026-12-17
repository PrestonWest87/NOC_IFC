using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

/// <summary>Transactional SQLite persistence for fiber incident snapshots and lifecycle events.</summary>
public sealed partial class SqliteFiberIncidentStore(SqliteConnectionFactory connections) : IFiberIncidentStore
{
    private const string DateFormat = "yyyy-MM-dd HH:mm:ss.ffffff";

    public async Task<FiberIncidentDetail?> GetAsync(int incidentId, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        return await ReadDetailAsync(connection, null, incidentId, cancellationToken);
    }

    public async Task<IReadOnlyList<FiberIncidentBoardRecord>> GetActiveBoardAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);

        var incidents = new List<FiberIncident>();
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT id, status, started_at_utc, a_location, z_location, start_splice_id, end_splice_id,
                       on_site_contact_name, on_site_contact_phone, on_site_contact_email, route_state,
                       route_retrieved_at_utc, route_source_revision, closure_reason, closure_brief,
                       closure_brief_generated_at_utc, created_at_utc, created_by, updated_at_utc, closed_at_utc, closed_by
                FROM fiber_incidents WHERE status = 'ACTIVE' ORDER BY started_at_utc DESC, id DESC
                """;
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken)) incidents.Add(ReadIncident(reader));
        }
        if (incidents.Count == 0) return [];

        var sections = new List<IncidentSection>();
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT s.id, s.incident_id, s.gis_span_id, s.name, s.from_node_id, s.to_node_id,
                       s.geometry_geojson, s.measured_length_m, s.restoration_state, s.restored_at_utc,
                       s.restored_by, s.source_revision, s.span_number, s.section
                FROM fiber_incident_sections AS s
                JOIN fiber_incidents AS i ON i.id = s.incident_id
                WHERE i.status = 'ACTIVE'
                ORDER BY s.incident_id, s.id
                """;
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                sections.Add(new IncidentSection(reader.GetInt32(0), reader.GetInt32(1), reader.GetString(2),
                    reader.GetString(3), reader.GetString(4), reader.GetString(5), reader.GetString(6),
                    reader.IsDBNull(7) ? null : reader.GetDouble(7), reader.GetString(8), ReadNullableDate(reader, 9),
                    ReadNullableInt(reader, 10), ReadNullableString(reader, 11), ReadNullableString(reader, 12), ReadNullableString(reader, 13)));
            }
        }

        var crews = new List<IncidentCrewAssignment>();
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT c.id, c.incident_id, c.crew_identity_id, c.crew_type, c.company_name, c.crew_name,
                       c.lead_name, c.email, c.phone, c.dispatched_at_utc, c.on_site_at_utc,
                       c.work_started_at_utc, c.work_completed_at_utc, c.created_at_utc, c.created_by
                FROM fiber_incident_crews AS c
                JOIN fiber_incidents AS i ON i.id = c.incident_id
                WHERE i.status = 'ACTIVE'
                ORDER BY c.incident_id, c.id
                """;
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                crews.Add(new IncidentCrewAssignment(reader.GetInt32(0), reader.GetInt32(1), reader.GetInt32(2),
                    reader.GetString(3), ReadNullableString(reader, 4), reader.GetString(5), ReadNullableString(reader, 6),
                    ReadNullableString(reader, 7), ReadNullableString(reader, 8), ReadNullableDate(reader, 9),
                    ReadNullableDate(reader, 10), ReadNullableDate(reader, 11), ReadNullableDate(reader, 12),
                    ParseDate(reader.GetString(13)), ReadNullableInt(reader, 14)));
            }
        }

        var sectionsByIncident = sections.GroupBy(section => section.IncidentId)
            .ToDictionary(group => group.Key, group => (IReadOnlyList<IncidentSection>)group.ToArray());
        var crewsByIncident = crews.GroupBy(crew => crew.IncidentId)
            .ToDictionary(group => group.Key, group => (IReadOnlyList<IncidentCrewAssignment>)group.ToArray());
        return incidents.Select(incident => new FiberIncidentBoardRecord(
            incident,
            sectionsByIncident.GetValueOrDefault(incident.Id) ?? [],
            crewsByIncident.GetValueOrDefault(incident.Id) ?? [])).ToArray();
    }

    public async Task<FiberIncidentDetail> CreateAsync(
        FiberIncident incident,
        IReadOnlyList<IncidentCircuitSnapshot> circuits,
        IReadOnlyList<IncidentCrewIdentity> initialCrewIdentities,
        IncidentRouteSnapshot initialRoute,
        FiberNetworkRoute? route,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();

        int incidentId;
        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO fiber_incidents (
                    status, started_at_utc, a_location, z_location, start_splice_id, end_splice_id,
                    on_site_contact_name, on_site_contact_phone, on_site_contact_email, route_state,
                    route_retrieved_at_utc, route_source_revision, closure_reason, closure_brief,
                    closure_brief_generated_at_utc, created_at_utc, created_by, updated_at_utc, closed_at_utc, closed_by)
                VALUES (
                    $status, $started_at, $a_location, $z_location, $start_splice_id, $end_splice_id,
                    $contact_name, $contact_phone, $contact_email, $route_state,
                    $route_retrieved_at, $route_source_revision, NULL, NULL, NULL,
                    $created_at, $created_by, $updated_at, NULL, NULL)
                """;
            Add(insert, "$status", incident.Status);
            Add(insert, "$started_at", Format(incident.StartedAtUtc));
            Add(insert, "$a_location", incident.ALocation);
            Add(insert, "$z_location", incident.ZLocation);
            Add(insert, "$start_splice_id", incident.StartSpliceId);
            Add(insert, "$end_splice_id", incident.EndSpliceId);
            Add(insert, "$contact_name", incident.OnSiteContactName);
            Add(insert, "$contact_phone", incident.OnSiteContactPhone);
            Add(insert, "$contact_email", incident.OnSiteContactEmail);
            Add(insert, "$route_state", incident.RouteState);
            Add(insert, "$route_retrieved_at", incident.RouteRetrievedAtUtc is { } retrieved ? Format(retrieved) : null);
            Add(insert, "$route_source_revision", incident.RouteSourceRevision);
            Add(insert, "$created_at", Format(incident.CreatedAtUtc));
            Add(insert, "$created_by", incident.CreatedBy);
            Add(insert, "$updated_at", Format(incident.UpdatedAtUtc));
            await insert.ExecuteNonQueryAsync(cancellationToken);
            incidentId = checked((int)(long)(await LastInsertIdAsync(connection, transaction, cancellationToken)));
        }

        foreach (var (circuit, index) in circuits.Select((value, index) => (value, index)))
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
            Add(insert, "$display_order", index);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        foreach (var crew in initialCrewIdentities)
        {
            var crewIdentityId = await InsertCrewIdentityAsync(connection, transaction, crew, cancellationToken);
            await using var assignment = connection.CreateCommand();
            assignment.Transaction = transaction;
            assignment.CommandText = """
                INSERT INTO fiber_incident_crews
                    (incident_id, crew_identity_id, crew_type, company_name, crew_name, lead_name, email, phone,
                     dispatched_at_utc, on_site_at_utc, work_started_at_utc, work_completed_at_utc, created_at_utc, created_by)
                VALUES ($incident_id, $identity_id, $crew_type, $company, $crew_name, $lead_name, $email, $phone,
                        NULL, NULL, NULL, NULL, $created_at, $created_by)
                """;
            Add(assignment, "$incident_id", incidentId);
            Add(assignment, "$identity_id", crewIdentityId);
            Add(assignment, "$crew_type", crew.CrewType);
            Add(assignment, "$company", crew.CompanyName);
            Add(assignment, "$crew_name", crew.CrewName);
            Add(assignment, "$lead_name", crew.LeadName);
            Add(assignment, "$email", crew.Email);
            Add(assignment, "$phone", crew.Phone);
            Add(assignment, "$created_at", Format(crew.CreatedAtUtc));
            Add(assignment, "$created_by", crew.CreatedBy ?? actor.Id);
            await assignment.ExecuteNonQueryAsync(cancellationToken);
        }

        var storedRoute = initialRoute with
        {
            IncidentId = incidentId,
            RouteState = route is null ? initialRoute.RouteState : "READY",
            RetrievedAtUtc = route?.RetrievedAtUtc ?? initialRoute.RetrievedAtUtc,
            SourceRevision = route?.SourceRevision ?? initialRoute.SourceRevision,
            SourceLinkId = route?.SourceLinkId ?? initialRoute.SourceLinkId,
            SourceLinkNameSnapshot = route?.SourceLinkName ?? initialRoute.SourceLinkNameSnapshot,
            TotalMeasuredLengthM = route?.TotalMeasuredLengthM ?? initialRoute.TotalMeasuredLengthM,
        };
        var routeSnapshotId = await InsertRouteSnapshotAsync(connection, transaction, storedRoute, cancellationToken);
        if (route is not null)
        {
            var sectionIds = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var span in route.Spans.OrderBy(span => span.Sequence))
            {
                if (sectionIds.ContainsKey(span.Id))
                {
                    throw new ArgumentException($"Network route contains duplicate span id '{span.Id}'.");
                }
                var sectionId = await InsertSectionAsync(connection, transaction, incidentId, route.SourceRevision, span, cancellationToken);
                sectionIds[span.Id] = sectionId;
                await InsertRouteSpanAsync(connection, transaction, routeSnapshotId, sectionId, span.Sequence, cancellationToken);
            }
            foreach (var point in route.Points)
            {
                await InsertRoutePointAsync(connection, transaction, incidentId, routeSnapshotId, point, route.SourceRevision, cancellationToken);
            }
        }

        var now = Format(DateTime.UtcNow);
        await InsertTimelineAsync(
            connection,
            transaction,
            incidentId,
            "INCIDENT_CREATED",
            route is null ? "Incident created; network route is pending or unavailable." : "Incident created with a confirmed network route.",
            DateTime.UtcNow,
            now,
            actor,
            routeSnapshotId,
            cancellationToken);
        await InsertAuditAsync(connection, transaction, actor, incidentId, "INCIDENT_CREATED", cancellationToken);

        var detail = await ReadDetailAsync(connection, transaction, incidentId, cancellationToken)
            ?? throw new InvalidOperationException("The newly created fiber incident could not be reloaded.");
        transaction.Commit();
        return detail;
    }

    private static async Task<int> InsertCrewIdentityAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IncidentCrewIdentity crew,
        CancellationToken cancellationToken)
    {
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO fiber_incident_crew_identities
                (crew_type, company_name, crew_name, lead_name, email, phone, created_at_utc, created_by, updated_at_utc)
            VALUES ($crew_type, $company, $crew_name, $lead_name, $email, $phone, $created_at, $created_by, $updated_at)
            """;
        Add(insert, "$crew_type", crew.CrewType);
        Add(insert, "$company", crew.CompanyName);
        Add(insert, "$crew_name", crew.CrewName);
        Add(insert, "$lead_name", crew.LeadName);
        Add(insert, "$email", crew.Email);
        Add(insert, "$phone", crew.Phone);
        Add(insert, "$created_at", Format(crew.CreatedAtUtc));
        Add(insert, "$created_by", crew.CreatedBy);
        Add(insert, "$updated_at", Format(crew.UpdatedAtUtc));
        await insert.ExecuteNonQueryAsync(cancellationToken);
        return checked((int)(long)(await LastInsertIdAsync(connection, transaction, cancellationToken)));
    }

    private static async Task<int> InsertRouteSnapshotAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IncidentRouteSnapshot route,
        CancellationToken cancellationToken)
    {
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO fiber_incident_routes
                (incident_id, kind, start_splice_id, end_splice_id, route_state, retrieved_at_utc, source_revision,
                 source_link_id, source_link_name_snapshot, total_measured_length_m)
            VALUES ($incident_id, $kind, $start_splice_id, $end_splice_id, $route_state, $retrieved_at,
                    $source_revision, $source_link_id, $source_link_name, $length)
            """;
        Add(insert, "$incident_id", route.IncidentId);
        Add(insert, "$kind", route.Kind);
        Add(insert, "$start_splice_id", route.StartSpliceId);
        Add(insert, "$end_splice_id", route.EndSpliceId);
        Add(insert, "$route_state", route.RouteState);
        Add(insert, "$retrieved_at", route.RetrievedAtUtc is { } retrieved ? Format(retrieved) : null);
        Add(insert, "$source_revision", route.SourceRevision);
        Add(insert, "$source_link_id", route.SourceLinkId);
        Add(insert, "$source_link_name", route.SourceLinkNameSnapshot);
        Add(insert, "$length", route.TotalMeasuredLengthM);
        await insert.ExecuteNonQueryAsync(cancellationToken);
        return checked((int)(long)(await LastInsertIdAsync(connection, transaction, cancellationToken)));
    }

    private static async Task<int> InsertSectionAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int incidentId,
        string? sourceRevision,
        FiberNetworkSpan span,
        CancellationToken cancellationToken)
    {
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO fiber_incident_sections
                (incident_id, gis_span_id, name, from_node_id, to_node_id, geometry_geojson, measured_length_m,
                 restoration_state, restored_at_utc, restored_by, source_revision, span_number, section)
            VALUES ($incident_id, $span_id, $name, $from_node_id, $to_node_id, $geometry, $length,
                    'DAMAGED', NULL, NULL, $source_revision, $span_number, $section)
            """;
        Add(insert, "$incident_id", incidentId);
        Add(insert, "$span_id", span.Id);
        Add(insert, "$name", span.Name);
        Add(insert, "$from_node_id", span.FromNodeId);
        Add(insert, "$to_node_id", span.ToNodeId);
        Add(insert, "$geometry", span.GeometryGeoJson);
        Add(insert, "$length", NormalizeLength(span.MeasuredLengthM));
        Add(insert, "$source_revision", sourceRevision);
        Add(insert, "$span_number", span.SpanNumber);
        Add(insert, "$section", span.Section);
        await insert.ExecuteNonQueryAsync(cancellationToken);
        return checked((int)(long)(await LastInsertIdAsync(connection, transaction, cancellationToken)));
    }

    private static async Task InsertRouteSpanAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int routeSnapshotId,
        int sectionId,
        int sequence,
        CancellationToken cancellationToken)
    {
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO fiber_incident_route_spans (route_snapshot_id, incident_section_id, sequence)
            VALUES ($route_id, $section_id, $sequence)
            """;
        Add(insert, "$route_id", routeSnapshotId);
        Add(insert, "$section_id", sectionId);
        Add(insert, "$sequence", sequence);
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task InsertRoutePointAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int incidentId,
        int routeSnapshotId,
        FiberNetworkPoint point,
        string? sourceRevision,
        CancellationToken cancellationToken)
    {
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO fiber_incident_route_points
                (route_snapshot_id, incident_id, gis_feature_id, kind, name, on_span_id, sequence, geometry_geojson, source_revision)
            VALUES ($route_id, $incident_id, $feature_id, $kind, $name, $span_id, $sequence, $geometry, $source_revision)
            """;
        Add(insert, "$route_id", routeSnapshotId);
        Add(insert, "$incident_id", incidentId);
        Add(insert, "$feature_id", point.Id);
        Add(insert, "$kind", point.Kind);
        Add(insert, "$name", point.Name);
        Add(insert, "$span_id", point.OnSpanId);
        Add(insert, "$sequence", point.Sequence);
        Add(insert, "$geometry", point.GeometryGeoJson);
        Add(insert, "$source_revision", sourceRevision);
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task InsertTimelineAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int incidentId,
        string eventType,
        string body,
        DateTime eventAt,
        string recordedAt,
        AuthenticatedUser actor,
        int routeSnapshotId,
        CancellationToken cancellationToken)
    {
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO fiber_incident_timeline
                (incident_id, event_type, body, event_at_utc, recorded_at_utc, actor_user_id,
                 actor_display_name, crew_assignment_id, section_id, communication_id, route_snapshot_id,
                 range_start_splice_id, range_end_splice_id)
            VALUES ($incident_id, $event_type, $body, $event_at, $recorded_at, $actor_id,
                    $actor_name, NULL, NULL, NULL, $route_id, NULL, NULL)
            """;
        Add(insert, "$incident_id", incidentId);
        Add(insert, "$event_type", eventType);
        Add(insert, "$body", body);
        Add(insert, "$event_at", Format(eventAt));
        Add(insert, "$recorded_at", recordedAt);
        Add(insert, "$actor_id", actor.Id);
        Add(insert, "$actor_name", actor.Username);
        Add(insert, "$route_id", routeSnapshotId);
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task InsertAuditAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        AuthenticatedUser actor,
        int incidentId,
        string eventType,
        CancellationToken cancellationToken)
    {
        await using var audit = connection.CreateCommand();
        audit.Transaction = transaction;
        audit.CommandText = """
            INSERT INTO account_audit_events (actor_user_id, subject_user_id, event_type, event_detail, created_at)
            VALUES ($actor_id, NULL, 'fiber_incident_created', $detail, $created_at)
            """;
        Add(audit, "$actor_id", actor.Id);
        Add(audit, "$detail", JsonSerializer.Serialize(new { incident_id = incidentId, event_type = eventType, outcome = "created" }));
        Add(audit, "$created_at", Format(DateTime.UtcNow));
        await audit.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<FiberIncidentDetail?> ReadDetailAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int incidentId,
        CancellationToken cancellationToken)
    {
        FiberIncident? incident = null;
        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                SELECT id, status, started_at_utc, a_location, z_location, start_splice_id, end_splice_id,
                       on_site_contact_name, on_site_contact_phone, on_site_contact_email, route_state,
                       route_retrieved_at_utc, route_source_revision, closure_reason, closure_brief,
                       closure_brief_generated_at_utc, created_at_utc, created_by, updated_at_utc, closed_at_utc, closed_by
                FROM fiber_incidents WHERE id = $id
                """;
            Add(command, "$id", incidentId);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                incident = ReadIncident(reader);
            }
        }
        if (incident is null) return null;

        var circuits = await ReadRowsAsync(connection, transaction, incidentId,
            "SELECT id, incident_id, source_directory_id, circuit_network_order_id, company, a_location, z_location, display_order FROM fiber_incident_circuits WHERE incident_id = $id ORDER BY display_order, id",
            reader => new IncidentCircuitSnapshot(reader.GetInt32(0), reader.GetInt32(1), ReadNullableInt(reader, 2),
                reader.GetString(3), reader.GetString(4), reader.GetString(5), reader.GetString(6), reader.GetInt32(7)), cancellationToken);
        var routes = await ReadRowsAsync(connection, transaction, incidentId,
            "SELECT id, incident_id, kind, start_splice_id, end_splice_id, route_state, retrieved_at_utc, source_revision, source_link_id, source_link_name_snapshot, total_measured_length_m FROM fiber_incident_routes WHERE incident_id = $id ORDER BY id",
            reader => new IncidentRouteSnapshot(reader.GetInt32(0), reader.GetInt32(1), reader.GetString(2), reader.GetString(3), reader.GetString(4),
                reader.GetString(5), ReadNullableDate(reader, 6), ReadNullableString(reader, 7), ReadNullableString(reader, 8),
                ReadNullableString(reader, 9), reader.IsDBNull(10) ? null : reader.GetDouble(10)), cancellationToken);
        var sections = await ReadRowsAsync(connection, transaction, incidentId,
            "SELECT id, incident_id, gis_span_id, name, from_node_id, to_node_id, geometry_geojson, measured_length_m, restoration_state, restored_at_utc, restored_by, source_revision, span_number, section FROM fiber_incident_sections WHERE incident_id = $id ORDER BY id",
            reader => new IncidentSection(reader.GetInt32(0), reader.GetInt32(1), reader.GetString(2), reader.GetString(3), reader.GetString(4),
                reader.GetString(5), reader.GetString(6), reader.IsDBNull(7) ? null : reader.GetDouble(7), reader.GetString(8),
                ReadNullableDate(reader, 9), ReadNullableInt(reader, 10), ReadNullableString(reader, 11),
                ReadNullableString(reader, 12), ReadNullableString(reader, 13)), cancellationToken);
        var routeSpans = await ReadRowsAsync(connection, transaction, incidentId,
            "SELECT rs.route_snapshot_id, rs.incident_section_id, rs.sequence FROM fiber_incident_route_spans AS rs JOIN fiber_incident_routes AS r ON r.id = rs.route_snapshot_id WHERE r.incident_id = $id ORDER BY rs.route_snapshot_id, rs.sequence",
            reader => new IncidentRouteSpan(reader.GetInt32(0), reader.GetInt32(1), reader.GetInt32(2)), cancellationToken);
        var points = await ReadRowsAsync(connection, transaction, incidentId,
            "SELECT id, route_snapshot_id, incident_id, gis_feature_id, kind, name, on_span_id, sequence, geometry_geojson, source_revision FROM fiber_incident_route_points WHERE incident_id = $id ORDER BY route_snapshot_id, sequence, id",
            reader => new IncidentRoutePoint(reader.GetInt32(0), reader.GetInt32(1), reader.GetInt32(2), reader.GetString(3), reader.GetString(4),
                reader.GetString(5), ReadNullableString(reader, 6), ReadNullableInt(reader, 7), reader.GetString(8), ReadNullableString(reader, 9)), cancellationToken);
        var crews = await ReadRowsAsync(connection, transaction, incidentId,
            "SELECT id, incident_id, crew_identity_id, crew_type, company_name, crew_name, lead_name, email, phone, dispatched_at_utc, on_site_at_utc, work_started_at_utc, work_completed_at_utc, created_at_utc, created_by FROM fiber_incident_crews WHERE incident_id = $id ORDER BY id",
            reader => new IncidentCrewAssignment(reader.GetInt32(0), reader.GetInt32(1), reader.GetInt32(2), reader.GetString(3),
                ReadNullableString(reader, 4), reader.GetString(5), ReadNullableString(reader, 6), ReadNullableString(reader, 7), ReadNullableString(reader, 8),
                ReadNullableDate(reader, 9), ReadNullableDate(reader, 10), ReadNullableDate(reader, 11), ReadNullableDate(reader, 12),
                ParseDate(reader.GetString(13)), ReadNullableInt(reader, 14)), cancellationToken);
        var timeline = await ReadRowsAsync(connection, transaction, incidentId,
            "SELECT id, incident_id, event_type, body, event_at_utc, recorded_at_utc, actor_user_id, actor_display_name, crew_assignment_id, section_id, communication_id, route_snapshot_id, range_start_splice_id, range_end_splice_id FROM fiber_incident_timeline WHERE incident_id = $id ORDER BY event_at_utc, id",
            reader => new IncidentTimelineEntry(reader.GetInt32(0), reader.GetInt32(1), reader.GetString(2), ReadNullableString(reader, 3),
                ParseDate(reader.GetString(4)), ParseDate(reader.GetString(5)), ReadNullableInt(reader, 6), ReadNullableString(reader, 7),
                ReadNullableInt(reader, 8), ReadNullableInt(reader, 9), ReadNullableInt(reader, 10), ReadNullableInt(reader, 11),
                ReadNullableString(reader, 12), ReadNullableString(reader, 13)), cancellationToken);

        return new FiberIncidentDetail(incident, routes, sections, routeSpans, points, circuits, crews, timeline);
    }

    private static async Task<IReadOnlyList<T>> ReadRowsAsync<T>(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int incidentId,
        string sql,
        Func<SqliteDataReader, T> map,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        Add(command, "$id", incidentId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var rows = new List<T>();
        while (await reader.ReadAsync(cancellationToken)) rows.Add(map(reader));
        return rows;
    }

    private static async Task<long> LastInsertIdAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT last_insert_rowid()";
        return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
    }

    private static void Add(SqliteCommand command, string name, object? value) =>
        command.Parameters.AddWithValue(name, value ?? DBNull.Value);

    private static FiberIncident ReadIncident(SqliteDataReader reader) => new(
        reader.GetInt32(0), reader.GetString(1), ParseDate(reader.GetString(2)), reader.GetString(3), reader.GetString(4),
        reader.GetString(5), reader.GetString(6), reader.GetString(7), ReadNullableString(reader, 8), ReadNullableString(reader, 9),
        reader.GetString(10), ReadNullableDate(reader, 11), ReadNullableString(reader, 12), ReadNullableString(reader, 13),
        ReadNullableString(reader, 14), ReadNullableDate(reader, 15), ParseDate(reader.GetString(16)),
        ReadNullableInt(reader, 17), ParseDate(reader.GetString(18)), ReadNullableDate(reader, 19), ReadNullableInt(reader, 20));

    private static double? NormalizeLength(double? value) =>
        value is { } length && double.IsFinite(length) && length > 0 ? length : null;

    private static string Format(DateTime value) =>
        DateTime.SpecifyKind(value, DateTimeKind.Utc).ToString(DateFormat, CultureInfo.InvariantCulture);

    private static DateTime ParseDate(string value) =>
        DateTime.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);

    private static DateTime? ReadNullableDate(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : ParseDate(reader.GetString(ordinal));

    private static int? ReadNullableInt(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetInt32(ordinal);

    private static string? ReadNullableString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);
}
