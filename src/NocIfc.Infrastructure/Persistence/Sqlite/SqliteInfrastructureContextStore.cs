using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Reporting;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

/// <summary>
/// Reads the events that overlap a stability window from <c>solarwinds_alerts</c> (with <c>monitored_locations</c>),
/// <c>fiber_incidents</c>, and <c>regional_hazards</c>. Each list is capped so the brief prompt stays small.
/// </summary>
public sealed class SqliteInfrastructureContextStore(SqliteConnectionFactory connections) : IInfrastructureContextStore
{
    public const int MaxAlertGroups = 40;
    public const int MaxFiberIncidents = 20;
    public const int MaxWeatherAlerts = 30;
    public const int MaxMaintenanceSites = 20;
    public const int MaxOperationalEmails = 40;
    public const int MaxShiftLogs = 30;

    public async Task<InfrastructureContext> GetAsync(DateTime fromUtc, DateTime toUtc, InfrastructureContextScope scope, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        var from = FormatDate(fromUtc);
        var to = FormatDate(toUtc);

        var alertTotal = 0;
        var alertGroups = new List<InfrastructureAlertGroup>();
        var maintenance = new List<InfrastructureMaintenanceSite>();
        if (scope.Alerts && scope.SiteTypes is not { Count: 0 })
        {
            // Open during the window: received before its end and not resolved before its start. Non-administrators see
            // only alerts mapped to a site of an allowed type, as on the AIOps board; administrators also see unmapped alerts.
            const string alertsInWindow = """
                FROM solarwinds_alerts a LEFT JOIN monitored_locations l ON l.name = a.mapped_location
                WHERE a.received_at IS NOT NULL AND a.received_at < $to AND (a.resolved_at IS NULL OR a.resolved_at >= $from)
                """;
            await using (var count = connection.CreateCommand())
            {
                count.CommandText = $"SELECT count(*) {alertsInWindow} {SiteTypeFilter(count, scope.SiteTypes)}";
                count.Parameters.AddWithValue("$from", from);
                count.Parameters.AddWithValue("$to", to);
                alertTotal = Convert.ToInt32(await count.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
            }
            await using (var groups = connection.CreateCommand())
            {
                groups.CommandText = $"""
                    SELECT COALESCE(a.mapped_location, 'Unmapped node ' || COALESCE(a.node_name, 'unknown')) AS site,
                           COALESCE(l.loc_type, 'Unknown'), l.priority, COALESCE(a.event_category, 'Unknown') AS category,
                           group_concat(DISTINCT COALESCE(a.device_type, 'Unknown')), count(*), sum(a.resolved_at IS NULL),
                           min(a.received_at), max(a.received_at), max(a.resolved_at)
                    {alertsInWindow} {SiteTypeFilter(groups, scope.SiteTypes)}
                    GROUP BY site, category
                    ORDER BY count(*) DESC, min(a.received_at)
                    LIMIT {MaxAlertGroups}
                    """;
                groups.Parameters.AddWithValue("$from", from);
                groups.Parameters.AddWithValue("$to", to);
                await using var reader = await groups.ExecuteReaderAsync(cancellationToken);
                while (await reader.ReadAsync(cancellationToken))
                {
                    alertGroups.Add(new InfrastructureAlertGroup(
                        reader.GetString(0), reader.GetString(1), NullableString(reader, 2), reader.GetString(3), reader.GetString(4),
                        reader.GetInt32(5), reader.GetInt32(6), Utc(reader, 7)!.Value, Utc(reader, 8)!.Value, Utc(reader, 9)));
                }
            }
            await using (var sites = connection.CreateCommand())
            {
                sites.CommandText = $"""
                    SELECT l.name, COALESCE(l.loc_type, 'Unknown'), l.maintenance_reason, l.maintenance_etr
                    FROM monitored_locations l
                    WHERE l.under_maintenance = 1 AND l.name IS NOT NULL {SiteTypeFilter(sites, scope.SiteTypes)}
                    ORDER BY l.name LIMIT {MaxMaintenanceSites}
                    """;
                await using var reader = await sites.ExecuteReaderAsync(cancellationToken);
                while (await reader.ReadAsync(cancellationToken))
                {
                    maintenance.Add(new InfrastructureMaintenanceSite(reader.GetString(0), reader.GetString(1), NullableString(reader, 2), Utc(reader, 3)));
                }
            }
        }

        var fiber = new List<InfrastructureFiberIncident>();
        if (scope.FiberIncidents)
        {
            await using var command = connection.CreateCommand();
            command.CommandText = $"""
                SELECT id, status, started_at_utc, closed_at_utc, a_location, z_location, closure_reason
                FROM fiber_incidents
                WHERE started_at_utc < $to AND (closed_at_utc IS NULL OR closed_at_utc >= $from)
                ORDER BY started_at_utc LIMIT {MaxFiberIncidents}
                """;
            command.Parameters.AddWithValue("$from", from);
            command.Parameters.AddWithValue("$to", to);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                fiber.Add(new InfrastructureFiberIncident(
                    reader.GetInt32(0), reader.GetString(1), Utc(reader, 2)!.Value, Utc(reader, 3), reader.GetString(4), reader.GetString(5), NullableString(reader, 6)));
            }
        }

        var weather = new List<InfrastructureWeatherAlert>();
        if (scope.Weather)
        {
            // Cancelled and superseded messages are left out; a superseding update carries the same event.
            await using var command = connection.CreateCommand();
            command.CommandText = $"""
                SELECT COALESCE(hazard_type, 'Unknown'), COALESCE(severity, 'Unknown'), COALESCE(title, ''), location, coverage_scope,
                       COALESCE(effective_at, onset_at, sent_at) AS starts, COALESCE(event_ending_at, expires_at) AS ends
                FROM regional_hazards
                WHERE status NOT IN ('cancelled', 'superseded')
                  AND COALESCE(effective_at, onset_at, sent_at, updated_at) < $to
                  AND (COALESCE(event_ending_at, expires_at) IS NULL OR COALESCE(event_ending_at, expires_at) >= $from)
                ORDER BY CASE severity WHEN 'Extreme' THEN 0 WHEN 'Severe' THEN 1 WHEN 'Moderate' THEN 2 WHEN 'Minor' THEN 3 ELSE 4 END, starts
                LIMIT {MaxWeatherAlerts}
                """;
            command.Parameters.AddWithValue("$from", from);
            command.Parameters.AddWithValue("$to", to);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                weather.Add(new InfrastructureWeatherAlert(
                    reader.GetString(0), reader.GetString(1), reader.GetString(2), NullableString(reader, 3), NullableString(reader, 4), Utc(reader, 5), Utc(reader, 6)));
            }
        }

        var emails = new List<InfrastructureOperationalEmail>();
        if (scope.OperationalEmails)
        {
            // Sent at least once; BCC copies and the other company messages of a fan-out group repeat the same notice, and the
            // Morning Report is a shift summary rather than an event.
            await using var command = connection.CreateCommand();
            command.CommandText = $"""
                SELECT e.id, e.template_key, e.last_sent_at, e.subject, e.fields_json
                FROM operational_emails e
                WHERE e.last_sent_at IS NOT NULL AND e.last_sent_at >= $since AND e.last_sent_at < $to
                  AND e.bcc_copy_only = 0 AND e.template_key != 'morning_report'
                  AND (e.group_id IS NULL OR e.id = (SELECT min(g.id) FROM operational_emails g WHERE g.group_id = e.group_id AND g.bcc_copy_only = 0))
                ORDER BY e.last_sent_at DESC LIMIT {MaxOperationalEmails}
                """;
            command.Parameters.AddWithValue("$since", FormatDate(fromUtc.AddDays(-IInfrastructureContextStore.OperationalEmailLookbackDays)));
            command.Parameters.AddWithValue("$to", to);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                emails.Add(new InfrastructureOperationalEmail(
                    reader.GetInt32(0), reader.GetString(1), Utc(reader, 2)!.Value, reader.GetString(3), TextFields(NullableString(reader, 4))));
            }
        }

        var shiftLogs = new List<InfrastructureShiftLog>();
        if (scope.ShiftLogs && scope.ShiftLogRoles is not { Count: 0 })
        {
            // Written during the window; generated End of Day/Week rollups summarize other entries, so they are left out.
            await using var command = connection.CreateCommand();
            var roles = "";
            if (scope.ShiftLogRoles is not null)
            {
                var names = scope.ShiftLogRoles.Order(StringComparer.Ordinal).ToArray();
                for (var index = 0; index < names.Length; index++) command.Parameters.AddWithValue($"$role{index}", names[index]);
                roles = $"AND author_role IN ({string.Join(", ", names.Select((_, index) => $"$role{index}"))})";
            }
            command.CommandText = $"""
                SELECT id, COALESCE(analyst, 'Unknown'), COALESCE(author_role, ''), COALESCE(shift_period, ''), created_at, COALESCE(content, '')
                FROM shift_logs
                WHERE is_deleted = 0 AND created_at >= $from AND created_at < $to
                  AND (shift_period IS NULL OR shift_period NOT IN ('End of Day', 'End of Week')) {roles}
                ORDER BY created_at LIMIT {MaxShiftLogs}
                """;
            command.Parameters.AddWithValue("$from", from);
            command.Parameters.AddWithValue("$to", to);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                shiftLogs.Add(new InfrastructureShiftLog(
                    reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), Utc(reader, 4)!.Value, reader.GetString(5)));
            }
        }

        return new InfrastructureContext(alertTotal, alertGroups, fiber, weather, maintenance, emails, shiftLogs);
    }

    private static string SiteTypeFilter(SqliteCommand command, IReadOnlySet<string>? siteTypes)
    {
        if (siteTypes is null) return "";
        var types = siteTypes.Order(StringComparer.Ordinal).ToArray();
        for (var index = 0; index < types.Length; index++) command.Parameters.AddWithValue($"$site_type{index}", types[index]);
        return $"AND l.loc_type IN ({string.Join(", ", types.Select((_, index) => $"$site_type{index}"))})";
    }

    private static IReadOnlyDictionary<string, string> TextFields(string? json)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(json)) return fields;
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object) return fields;
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (property.Value.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(property.Value.GetString()))
                    fields[property.Name] = property.Value.GetString()!;
            }
        }
        catch (JsonException)
        {
            // A malformed snapshot still contributes its subject and send time.
        }
        return fields;
    }

    private static string? NullableString(SqliteDataReader reader, int ordinal) => reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private static DateTime? Utc(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : DateTime.SpecifyKind(reader.GetDateTime(ordinal), DateTimeKind.Utc);

    private static string FormatDate(DateTime value) => value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
}
