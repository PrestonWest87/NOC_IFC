using System.Globalization;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Domain.Reporting;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteInfrastructureStabilityStore(SqliteConnectionFactory connections) : IInfrastructureStabilityStore
{
    public async Task UpsertAsync(IReadOnlyList<InfrastructureStabilitySample> samples, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction();
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO infrastructure_stability (metric, sampled_at, availability, response_time_ms, packet_loss, percent_down)
            VALUES ($metric, $sampled_at, $availability, $response_time_ms, $packet_loss, $percent_down)
            ON CONFLICT(metric, sampled_at) DO UPDATE SET
                availability = excluded.availability,
                response_time_ms = excluded.response_time_ms,
                packet_loss = excluded.packet_loss,
                percent_down = excluded.percent_down
            """;
        var metric = command.Parameters.Add("$metric", Microsoft.Data.Sqlite.SqliteType.Text);
        var sampledAt = command.Parameters.Add("$sampled_at", Microsoft.Data.Sqlite.SqliteType.Text);
        var availability = command.Parameters.Add("$availability", Microsoft.Data.Sqlite.SqliteType.Real);
        var responseTime = command.Parameters.Add("$response_time_ms", Microsoft.Data.Sqlite.SqliteType.Real);
        var packetLoss = command.Parameters.Add("$packet_loss", Microsoft.Data.Sqlite.SqliteType.Real);
        var percentDown = command.Parameters.Add("$percent_down", Microsoft.Data.Sqlite.SqliteType.Real);
        foreach (var sample in samples)
        {
            metric.Value = sample.Metric;
            sampledAt.Value = FormatDate(sample.SampledAtUtc);
            availability.Value = sample.Availability;
            responseTime.Value = (object?)sample.ResponseTimeMs ?? DBNull.Value;
            packetLoss.Value = (object?)sample.PacketLoss ?? DBNull.Value;
            percentDown.Value = (object?)sample.PercentDown ?? DBNull.Value;
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
        await transaction.CommitAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<InfrastructureStabilitySample>> GetSinceAsync(DateTime sinceUtc, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT metric, sampled_at, availability, response_time_ms, packet_loss, percent_down
            FROM infrastructure_stability
            WHERE sampled_at >= $since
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

    private static double? ReadDouble(Microsoft.Data.Sqlite.SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetDouble(ordinal);

    private static string FormatDate(DateTime value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
}
