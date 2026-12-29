using System.Globalization;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Domain.Reporting;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

/// <summary>
/// Stores stability samples in <c>infrastructure_stability</c>, each pointing at its device in
/// <c>infrastructure_stability_devices</c> so a node or interface name is stored once rather than on every hourly row.
/// </summary>
public sealed class SqliteInfrastructureStabilityStore(SqliteConnectionFactory connections) : IInfrastructureStabilityStore
{
    public async Task UpsertAsync(IReadOnlyList<InfrastructureStabilitySample> samples, DateTime deleteBeforeUtc, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction();

        await using var device = connection.CreateCommand();
        device.Transaction = transaction;
        device.CommandText = """
            INSERT INTO infrastructure_stability_devices (metric, node, interface, description)
            VALUES ($metric, $node, $interface, $description)
            ON CONFLICT(metric, node, interface) DO UPDATE SET description = excluded.description
            RETURNING id
            """;
        var deviceMetric = device.Parameters.Add("$metric", SqliteType.Text);
        var node = device.Parameters.Add("$node", SqliteType.Text);
        var deviceInterface = device.Parameters.Add("$interface", SqliteType.Text);
        var description = device.Parameters.Add("$description", SqliteType.Text);

        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO infrastructure_stability (metric, device_id, sampled_at, availability, response_time_ms, packet_loss, percent_down)
            VALUES ($metric, $device_id, $sampled_at, $availability, $response_time_ms, $packet_loss, $percent_down)
            ON CONFLICT(device_id, sampled_at) DO UPDATE SET
                availability = excluded.availability,
                response_time_ms = excluded.response_time_ms,
                packet_loss = excluded.packet_loss,
                percent_down = excluded.percent_down
            """;
        var metric = command.Parameters.Add("$metric", SqliteType.Text);
        var deviceId = command.Parameters.Add("$device_id", SqliteType.Integer);
        var sampledAt = command.Parameters.Add("$sampled_at", SqliteType.Text);
        var availability = command.Parameters.Add("$availability", SqliteType.Real);
        var responseTime = command.Parameters.Add("$response_time_ms", SqliteType.Real);
        var packetLoss = command.Parameters.Add("$packet_loss", SqliteType.Real);
        var percentDown = command.Parameters.Add("$percent_down", SqliteType.Real);

        var deviceIds = new Dictionary<(string, string, string), long>();
        foreach (var sample in samples)
        {
            var key = (sample.Metric, sample.Node, sample.Interface);
            if (!deviceIds.TryGetValue(key, out var id))
            {
                deviceMetric.Value = sample.Metric;
                node.Value = sample.Node;
                deviceInterface.Value = sample.Interface;
                description.Value = sample.Description;
                deviceIds[key] = id = Convert.ToInt64(await device.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
            }
            metric.Value = sample.Metric;
            deviceId.Value = id;
            sampledAt.Value = FormatDate(sample.SampledAtUtc);
            availability.Value = sample.Availability;
            responseTime.Value = (object?)sample.ResponseTimeMs ?? DBNull.Value;
            packetLoss.Value = (object?)sample.PacketLoss ?? DBNull.Value;
            percentDown.Value = (object?)sample.PercentDown ?? DBNull.Value;
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await using var cleanup = connection.CreateCommand();
        cleanup.Transaction = transaction;
        // Metric-level rows from the pre-device report would double count an hour that now has per-device rows.
        cleanup.CommandText = """
            DELETE FROM infrastructure_stability
            WHERE device_id IS NULL AND EXISTS (
                SELECT 1 FROM infrastructure_stability n
                WHERE n.sampled_at = infrastructure_stability.sampled_at AND n.metric = infrastructure_stability.metric AND n.device_id IS NOT NULL);
            DELETE FROM infrastructure_stability WHERE sampled_at < $before;
            DELETE FROM infrastructure_stability_devices
            WHERE NOT EXISTS (SELECT 1 FROM infrastructure_stability s WHERE s.device_id = infrastructure_stability_devices.id);
            """;
        cleanup.Parameters.AddWithValue("$before", FormatDate(deleteBeforeUtc));
        await cleanup.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<InfrastructureStabilitySample>> GetHourlyAveragesSinceAsync(DateTime sinceUtc, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT metric, sampled_at, avg(availability), avg(response_time_ms), avg(packet_loss), avg(percent_down)
            FROM infrastructure_stability
            WHERE sampled_at >= $since
            GROUP BY metric, sampled_at
            ORDER BY sampled_at ASC
            """;
        command.Parameters.AddWithValue("$since", FormatDate(sinceUtc));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var samples = new List<InfrastructureStabilitySample>();
        while (await reader.ReadAsync(cancellationToken))
        {
            samples.Add(new InfrastructureStabilitySample(
                reader.GetString(0), DateTime.SpecifyKind(reader.GetDateTime(1), DateTimeKind.Utc), reader.GetDouble(2),
                ReadDouble(reader, 3), ReadDouble(reader, 4), ReadDouble(reader, 5)));
        }
        return samples;
    }

    public async Task<IReadOnlyList<InfrastructureStabilityDeviceSummary>> GetDevicesAsync(
        string metric, DateTime fromUtc, DateTime toUtc, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        // With exactly one min() aggregate, SQLite takes the bare s.sampled_at from the row holding that minimum.
        command.CommandText = """
            SELECT d.node, d.interface, d.description,
                   (SELECT a.mapped_location FROM solarwinds_alerts a
                    WHERE a.node_name = d.node AND a.mapped_location IS NOT NULL
                    ORDER BY a.received_at DESC LIMIT 1),
                   count(*), avg(s.availability), avg(s.response_time_ms), avg(s.packet_loss), avg(s.percent_down),
                   min(s.availability), s.sampled_at
            FROM infrastructure_stability s JOIN infrastructure_stability_devices d ON d.id = s.device_id
            WHERE s.metric = $metric AND s.sampled_at > $from AND s.sampled_at <= $to
            GROUP BY d.id
            ORDER BY avg(s.availability) ASC, d.node, d.interface
            """;
        command.Parameters.AddWithValue("$metric", metric);
        command.Parameters.AddWithValue("$from", FormatDate(fromUtc));
        command.Parameters.AddWithValue("$to", FormatDate(toUtc));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var devices = new List<InfrastructureStabilityDeviceSummary>();
        while (await reader.ReadAsync(cancellationToken))
        {
            devices.Add(new InfrastructureStabilityDeviceSummary(
                reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3),
                reader.GetInt32(4), reader.GetDouble(5), ReadDouble(reader, 6), ReadDouble(reader, 7), ReadDouble(reader, 8),
                reader.GetDouble(9), DateTime.SpecifyKind(reader.GetDateTime(10), DateTimeKind.Utc)));
        }
        return devices;
    }

    private static double? ReadDouble(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetDouble(ordinal);

    private static string FormatDate(DateTime value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
}
