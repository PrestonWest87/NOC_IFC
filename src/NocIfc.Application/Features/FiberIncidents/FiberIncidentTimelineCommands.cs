using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.FiberIncidents;

public sealed class FiberIncidentTimelineCommands(IFiberIncidentStore incidents)
{
    public Task<FiberIncidentDetail> AddNoteAsync(
        int incidentId,
        string? body,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        if (incidentId <= 0) throw new ArgumentException("incidentId must be a positive integer.");
        var note = body?.Trim();
        if (string.IsNullOrWhiteSpace(note)) throw new ArgumentException("A timeline note is required.");
        if (note.Length > 20_000) throw new ArgumentException("A timeline note must be no longer than 20,000 characters.");
        return incidents.AddNoteAsync(incidentId, note, actor, cancellationToken);
    }
}
