using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed partial class SqliteFiberIncidentStore
{
    private const int MaxKmzBytes = 20 * 1024 * 1024;

    public async Task<IReadOnlyList<FiberIncident>> GetHistoryAsync(
        int? beforeId,
        int limit,
        CancellationToken cancellationToken)
    {
        if (limit is < 1 or > 250) throw new ArgumentOutOfRangeException(nameof(limit));
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT id, status, started_at_utc, a_location, z_location, start_splice_id, end_splice_id,
                   on_site_contact_name, on_site_contact_phone, on_site_contact_email, route_state,
                   route_retrieved_at_utc, route_source_revision, closure_reason, closure_brief,
                   closure_brief_generated_at_utc, created_at_utc, created_by, updated_at_utc, closed_at_utc, closed_by
            FROM fiber_incidents
            WHERE status = 'CLOSED' AND ($before_id IS NULL OR id < $before_id)
            ORDER BY id DESC LIMIT $limit
            """;
        Add(query, "$before_id", beforeId);
        Add(query, "$limit", limit);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        var incidents = new List<FiberIncident>();
        while (await reader.ReadAsync(cancellationToken)) incidents.Add(ReadIncident(reader));
        return incidents;
    }

    public async Task<IncidentArtifact?> GetArtifactAsync(int incidentId, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        return await ReadArtifactAsync(connection, null, incidentId, cancellationToken);
    }

    public async Task<FiberIncidentDetail> CloseIncidentAsync(
        int incidentId,
        DateTime expectedUpdatedAtUtc,
        bool confirmUnrestored,
        string? closureReason,
        string closureBrief,
        DateTime closedAtUtc,
        IncidentArtifact artifact,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        FiberIncident incident;
        await using (var query = connection.CreateCommand())
        {
            query.Transaction = transaction;
            query.CommandText = """
                SELECT id, status, started_at_utc, a_location, z_location, start_splice_id, end_splice_id,
                       on_site_contact_name, on_site_contact_phone, on_site_contact_email, route_state,
                       route_retrieved_at_utc, route_source_revision, closure_reason, closure_brief,
                       closure_brief_generated_at_utc, created_at_utc, created_by, updated_at_utc, closed_at_utc, closed_by
                FROM fiber_incidents WHERE id = $id
                """;
            Add(query, "$id", incidentId);
            await using var reader = await query.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken)) throw new KeyNotFoundException("Fiber incident not found.");
            incident = ReadIncident(reader);
        }
        if (incident.Status != "ACTIVE") throw new InvalidOperationException("Only active fiber incidents can be closed.");
        if (Format(incident.UpdatedAtUtc) != Format(expectedUpdatedAtUtc))
        {
            throw new InvalidOperationException("The incident changed while it was being closed. Reload it and try again.");
        }
        if (await ScalarLongAsync(connection, transaction,
                "SELECT count(*) FROM fiber_incident_communications WHERE incident_id = $incident_id AND state = 'SENDING'",
                ("$incident_id", incidentId), cancellationToken) > 0)
        {
            throw new InvalidOperationException("Wait for the incident update delivery attempt to finish before closing.");
        }
        var unresolved = await ScalarLongAsync(connection, transaction,
            "SELECT count(*) FROM fiber_incident_sections WHERE incident_id = $incident_id AND restoration_state = 'DAMAGED'",
            ("$incident_id", incidentId), cancellationToken);
        if (unresolved > 0 && !confirmUnrestored)
        {
            throw new InvalidOperationException("Confirm closure with unresolved fiber sections.");
        }
        if (unresolved > 0 && string.IsNullOrWhiteSpace(closureReason))
        {
            throw new ArgumentException("A closure reason is required while fiber sections remain unrestored.");
        }
        if (closureReason?.Length > 2_000 || closureBrief.Length > 20_000)
        {
            throw new ArgumentException("Closure reason or brief exceeds its stored length limit.");
        }
        ValidateArtifact(artifact, incidentId);

        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE fiber_incidents
                SET status = 'CLOSED', closure_reason = $reason, closure_brief = $brief,
                    closure_brief_generated_at_utc = $brief_at, closed_at_utc = $closed_at,
                    closed_by = $actor_id, updated_at_utc = $closed_at
                WHERE id = $id AND status = 'ACTIVE'
                """;
            Add(update, "$reason", closureReason);
            Add(update, "$brief", closureBrief);
            Add(update, "$brief_at", Format(closedAtUtc));
            Add(update, "$closed_at", Format(closedAtUtc));
            Add(update, "$actor_id", actor.Id);
            Add(update, "$id", incidentId);
            if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                throw new InvalidOperationException("The incident was closed by another operator.");
            }
        }
        await UpsertArtifactAsync(connection, transaction, artifact with { IncidentId = incidentId }, cancellationToken);
        await InsertArchiveTimelineAsync(connection, transaction, incidentId, "INCIDENT_CLOSED",
            unresolved == 0 ? "Incident closed with all affected sections restored." : $"Incident closed with {unresolved} unrestored section(s).",
            closedAtUtc, actor, cancellationToken);
        await InsertArchiveTimelineAsync(connection, transaction, incidentId, "ARTIFACT_OUTCOME",
            $"KMZ artifact {artifact.Status.ToLowerInvariant()}.", closedAtUtc, actor, cancellationToken);
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_closed",
            new { incident_id = incidentId, event_type = "INCIDENT_CLOSED", outcome = "closed", unresolved_sections = unresolved }, cancellationToken);
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_artifact_outcome",
            new { incident_id = incidentId, event_type = "ARTIFACT_OUTCOME", outcome = artifact.Status.ToLowerInvariant() }, cancellationToken);
        var detail = await ReadDetailAsync(connection, transaction, incidentId, cancellationToken)
            ?? throw new InvalidOperationException("The closed fiber incident could not be reloaded.");
        transaction.Commit();
        return detail;
    }

    public async Task<IncidentArtifact> SaveArtifactRetryAsync(
        int incidentId,
        IncidentArtifact artifact,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        if (await ScalarLongAsync(connection, transaction,
                "SELECT count(*) FROM fiber_incidents WHERE id = $incident_id AND status = 'CLOSED'",
                ("$incident_id", incidentId), cancellationToken) == 0)
        {
            throw new InvalidOperationException("Only closed incidents can retry artifact generation.");
        }
        var previous = await ReadArtifactAsync(connection, transaction, incidentId, cancellationToken)
            ?? throw new KeyNotFoundException("Incident KMZ artifact not found.");
        if (previous.Status is not ("UNAVAILABLE" or "FAILED"))
        {
            throw new InvalidOperationException("Only unavailable or failed KMZ artifacts can be retried.");
        }
        ValidateArtifact(artifact, incidentId);
        await UpsertArtifactAsync(connection, transaction, artifact with { IncidentId = incidentId }, cancellationToken);
        var now = DateTime.UtcNow;
        await InsertArchiveTimelineAsync(connection, transaction, incidentId, "ARTIFACT_OUTCOME",
            $"KMZ retry {artifact.Status.ToLowerInvariant()}.", now, actor, cancellationToken);
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_artifact_retry",
            new { incident_id = incidentId, event_type = "ARTIFACT_OUTCOME", outcome = artifact.Status.ToLowerInvariant() }, cancellationToken);
        var saved = await ReadArtifactAsync(connection, transaction, incidentId, cancellationToken)
            ?? throw new InvalidOperationException("The retried KMZ artifact could not be reloaded.");
        transaction.Commit();
        return saved;
    }

    public async Task RecordArtifactRetryUnavailableAsync(
        int incidentId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        if (await ScalarLongAsync(connection, transaction,
                "SELECT count(*) FROM fiber_incidents WHERE id = $incident_id AND status = 'CLOSED'",
                ("$incident_id", incidentId), cancellationToken) == 0)
        {
            throw new InvalidOperationException("Only closed incidents can retry KMZ generation.");
        }
        var artifact = await ReadArtifactAsync(connection, transaction, incidentId, cancellationToken)
            ?? throw new KeyNotFoundException("Incident KMZ artifact not found.");
        if (artifact.Status is not ("UNAVAILABLE" or "FAILED"))
        {
            throw new InvalidOperationException("Only unavailable or failed KMZ artifacts can be retried.");
        }
        var now = DateTime.UtcNow;
        await InsertArchiveTimelineAsync(connection, transaction, incidentId, "ARTIFACT_OUTCOME",
            "KMZ retry unavailable; prior artifact state retained.", now, actor, cancellationToken);
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_artifact_retry_unavailable",
            new { incident_id = incidentId, event_type = "ARTIFACT_OUTCOME", outcome = "retry_unavailable" }, cancellationToken);
        transaction.Commit();
    }

    private static void ValidateArtifact(IncidentArtifact artifact, int incidentId)
    {
        if (artifact.IncidentId != incidentId || artifact.Type != "KMZ"
            || artifact.Status is not ("READY" or "UNAVAILABLE" or "FAILED"))
        {
            throw new ArgumentException("Invalid incident KMZ artifact state.");
        }
        if (artifact.Status == "READY")
        {
            if (artifact.ContentBytes is null || artifact.ContentBytes.Length == 0 || artifact.ContentBytes.Length > MaxKmzBytes
                || artifact.ByteCount != artifact.ContentBytes.LongLength || artifact.Sha256 is null)
            {
                throw new ArgumentException("Ready KMZ bytes, byte count, and checksum must match and stay within 20 MiB.");
            }
            byte[] checksum;
            try { checksum = Convert.FromHexString(artifact.Sha256); }
            catch (FormatException) { throw new ArgumentException("Ready KMZ checksum must be a SHA-256 hex string."); }
            if (checksum.Length != SHA256.HashSizeInBytes
                || !CryptographicOperations.FixedTimeEquals(checksum, SHA256.HashData(artifact.ContentBytes)))
            {
                throw new ArgumentException("Ready KMZ checksum must match the saved bytes.");
            }
        }
        else if (artifact.ContentBytes is not null || artifact.ByteCount is not null || artifact.Sha256 is not null)
        {
            throw new ArgumentException("Unavailable or failed KMZ artifacts cannot contain partial bytes.");
        }
    }

    private static async Task UpsertArtifactAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IncidentArtifact artifact,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO fiber_incident_artifacts
                (incident_id, type, status, media_type, filename, content_bytes, byte_count, sha256, generated_at_utc, source_revision)
            VALUES ($incident_id, $type, $status, $media_type, $filename, $bytes, $byte_count, $sha256, $generated_at, $source_revision)
            ON CONFLICT(incident_id, type) DO UPDATE SET
                status = excluded.status, media_type = excluded.media_type, filename = excluded.filename,
                content_bytes = excluded.content_bytes, byte_count = excluded.byte_count, sha256 = excluded.sha256,
                generated_at_utc = excluded.generated_at_utc, source_revision = excluded.source_revision
            """;
        Add(command, "$incident_id", artifact.IncidentId);
        Add(command, "$type", artifact.Type);
        Add(command, "$status", artifact.Status);
        Add(command, "$media_type", artifact.MediaType);
        Add(command, "$filename", artifact.FileName);
        Add(command, "$bytes", artifact.ContentBytes);
        Add(command, "$byte_count", artifact.ByteCount);
        Add(command, "$sha256", artifact.Sha256);
        Add(command, "$generated_at", artifact.GeneratedAtUtc is { } generated ? Format(generated) : null);
        Add(command, "$source_revision", artifact.SourceRevision);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<IncidentArtifact?> ReadArtifactAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int incidentId,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = """
            SELECT id, incident_id, type, status, media_type, filename, content_bytes, byte_count, sha256, generated_at_utc, source_revision
            FROM fiber_incident_artifacts WHERE incident_id = $incident_id AND type = 'KMZ'
            """;
        Add(query, "$incident_id", incidentId);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken)) return null;
        return new IncidentArtifact(
            reader.GetInt32(0), reader.GetInt32(1), reader.GetString(2), reader.GetString(3), reader.GetString(4),
            reader.GetString(5), reader.IsDBNull(6) ? null : (byte[])reader[6], ReadNullableLong(reader, 7),
            ReadNullableString(reader, 8), ReadNullableDate(reader, 9), ReadNullableString(reader, 10));
    }

    private static async Task InsertArchiveTimelineAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int incidentId,
        string eventType,
        string body,
        DateTime eventAtUtc,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        var recordedAt = DateTime.UtcNow;
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO fiber_incident_timeline
                (incident_id, event_type, body, event_at_utc, recorded_at_utc, actor_user_id, actor_display_name,
                 crew_assignment_id, section_id, communication_id, route_snapshot_id, range_start_splice_id, range_end_splice_id)
            VALUES ($incident_id, $event_type, $body, $event_at, $recorded_at, $actor_id, $actor_name,
                    NULL, NULL, NULL, NULL, NULL, NULL)
            """;
        Add(insert, "$incident_id", incidentId);
        Add(insert, "$event_type", eventType);
        Add(insert, "$body", body);
        Add(insert, "$event_at", Format(eventAtUtc));
        Add(insert, "$recorded_at", Format(recordedAt));
        Add(insert, "$actor_id", actor.Id);
        Add(insert, "$actor_name", actor.Username);
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    private static long? ReadNullableLong(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetInt64(ordinal);
}
