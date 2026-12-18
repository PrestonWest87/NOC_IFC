using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed partial class SqliteFiberIncidentStore : IFiberIncidentBriefStore
{
    public async Task<FiberIncidentBrief?> GetBriefAsync(int incidentId, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT ai_brief, ai_brief_generated_at_utc FROM fiber_incidents WHERE id = $id";
        command.Parameters.AddWithValue("$id", incidentId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new FiberIncidentBrief(ReadNullableString(reader, 0), ReadNullableDate(reader, 1))
            : null;
    }

    public async Task SaveBriefAsync(int incidentId, string content, DateTime generatedAtUtc, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        // The brief is a derived read-out, so saving it leaves updated_at_utc (the close-out concurrency token) alone.
        command.CommandText = "UPDATE fiber_incidents SET ai_brief = $brief, ai_brief_generated_at_utc = $at WHERE id = $id";
        command.Parameters.AddWithValue("$brief", content);
        command.Parameters.AddWithValue("$at", Format(generatedAtUtc));
        command.Parameters.AddWithValue("$id", incidentId);
        if (await command.ExecuteNonQueryAsync(cancellationToken) == 0) throw new KeyNotFoundException("Fiber incident not found.");
    }
}
