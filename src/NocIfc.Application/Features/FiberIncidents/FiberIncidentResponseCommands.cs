using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.FiberIncidents;

public sealed record CreateIncidentCrewIdentityInput(
    string? CrewType,
    string? CompanyName,
    string? CrewName,
    string? LeadName,
    string? Email,
    string? Phone);

public sealed class FiberIncidentUnavailableException(string errorCode)
    : Exception("The fiber network data source is not currently available.")
{
    public string ErrorCode { get; } = errorCode;
}

public sealed class FiberIncidentResponseCommands(
    IFiberIncidentStore incidents,
    IFiberNetworkProvider network)
{
    private static readonly string[] Milestones = ["DISPATCHED", "ON_SITE", "WORK_STARTED", "WORK_COMPLETED"];

    public Task<IReadOnlyList<IncidentCrewIdentity>> GetCrewIdentitiesAsync(CancellationToken cancellationToken) =>
        incidents.GetCrewIdentitiesAsync(cancellationToken);

    public Task<IncidentCrewIdentity> CreateCrewIdentityAsync(
        CreateIncidentCrewIdentityInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken) =>
        incidents.CreateCrewIdentityAsync(BuildCrew(0, input, actor), actor, cancellationToken);

    /// <summary>Existing incident assignments keep the snapshot taken when the crew was assigned.</summary>
    public Task<IncidentCrewIdentity> UpdateCrewIdentityAsync(
        int crewIdentityId,
        CreateIncidentCrewIdentityInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(crewIdentityId, "crewIdentityId");
        return incidents.UpdateCrewIdentityAsync(BuildCrew(crewIdentityId, input, actor), actor, cancellationToken);
    }

    public Task DeleteCrewIdentityAsync(int crewIdentityId, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        Positive(crewIdentityId, "crewIdentityId");
        return incidents.DeleteCrewIdentityAsync(crewIdentityId, actor, cancellationToken);
    }

    public Task<IReadOnlyList<ActiveCrewAssignment>> GetActiveCrewAssignmentsAsync(CancellationToken cancellationToken) =>
        incidents.GetActiveCrewAssignmentsAsync(cancellationToken);

    private static IncidentCrewIdentity BuildCrew(int id, CreateIncidentCrewIdentityInput input, AuthenticatedUser actor)
    {
        var type = Required(input.CrewType, "crewType", 16).ToUpperInvariant();
        if (type is not ("AECC" or "CONTRACTOR"))
        {
            throw new ArgumentException("crewType must be AECC or CONTRACTOR.");
        }
        var company = Optional(input.CompanyName, "companyName", 128);
        if (type == "CONTRACTOR" && company is null)
        {
            throw new ArgumentException("companyName is required for a contractor crew.");
        }
        var now = DateTime.UtcNow;
        return new IncidentCrewIdentity(
            id,
            type,
            type == "AECC" ? "AECC" : company,
            Required(input.CrewName, "crewName", 128),
            Optional(input.LeadName, "leadName", 128),
            SiteContactRules.NormalizeOptional("email", input.Email),
            SiteContactRules.NormalizeOptional("phone", input.Phone),
            now,
            actor.Id,
            now);
    }

    public Task<FiberIncidentDetail> AssignCrewAsync(
        int incidentId,
        int crewIdentityId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(incidentId, "incidentId");
        Positive(crewIdentityId, "crewIdentityId");
        return incidents.AssignCrewAsync(incidentId, crewIdentityId, actor, cancellationToken);
    }

    public Task<FiberIncidentDetail> RecordMilestoneAsync(
        int incidentId,
        int assignmentId,
        string? milestone,
        DateTimeOffset? milestoneAt,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(incidentId, "incidentId");
        Positive(assignmentId, "assignmentId");
        var normalized = Required(milestone, "milestone", 32).ToUpperInvariant();
        if (!Milestones.Contains(normalized, StringComparer.Ordinal))
        {
            throw new ArgumentException("milestone must be DISPATCHED, ON_SITE, WORK_STARTED, or WORK_COMPLETED.");
        }
        var atUtc = milestoneAt?.UtcDateTime
            ?? throw new ArgumentException("milestoneAt is required and must include a timezone offset.");
        return incidents.UpdateCrewMilestoneAsync(incidentId, assignmentId, normalized, atUtc, actor, cancellationToken);
    }

    public async Task<FiberIncidentDetail> AddRouteAsync(
        int incidentId,
        string? startSpliceId,
        string? endSpliceId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(incidentId, "incidentId");
        var start = Required(startSpliceId, "startSpliceId", 128);
        var end = Required(endSpliceId, "endSpliceId", 128);
        var trace = await network.TraceRouteAsync(new FiberRouteQuery(start, end), cancellationToken);
        if (trace.Failure is FiberNetworkFailure.InvalidRoute or FiberNetworkFailure.Disconnected or FiberNetworkFailure.Ambiguous)
        {
            throw new ArgumentException("The configured network source confirmed that the selected splice points do not identify one connected route.");
        }
        if (trace.Failure != FiberNetworkFailure.None)
        {
            throw new FiberIncidentUnavailableException(trace.ErrorCode ?? "fiber_network_unavailable");
        }
        var route = trace.Value
            ?? throw new InvalidOperationException("The network provider returned a success status without a route.");
        FiberIncidentCommands.ValidateRoute(route, start, end);
        var snapshot = new IncidentRouteSnapshot(
            0,
            incidentId,
            "ADDITIONAL",
            start,
            end,
            "READY",
            route.RetrievedAtUtc,
            route.SourceRevision,
            route.SourceLinkId,
            route.SourceLinkName,
            route.TotalMeasuredLengthM);
        return await incidents.AddRouteAsync(incidentId, snapshot, route, actor, cancellationToken);
    }

    public Task<FiberIncidentDetail> RestoreRangeAsync(
        int incidentId,
        int routeSnapshotId,
        string? startSpliceId,
        string? endSpliceId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(incidentId, "incidentId");
        Positive(routeSnapshotId, "routeSnapshotId");
        return incidents.RestoreRangeAsync(
            incidentId,
            routeSnapshotId,
            Required(startSpliceId, "startSpliceId", 128),
            Required(endSpliceId, "endSpliceId", 128),
            actor,
            cancellationToken);
    }

    private static void Positive(int value, string field)
    {
        if (value <= 0) throw new ArgumentException($"{field} must be a positive integer.");
    }

    private static string Required(string? value, string field, int maximum)
    {
        var normalized = value?.Trim();
        if (string.IsNullOrEmpty(normalized)) throw new ArgumentException($"{field} is required.");
        if (normalized.Length > maximum) throw new ArgumentException($"{field} must be no longer than {maximum} characters.");
        if (normalized.Any(char.IsControl)) throw new ArgumentException($"{field} cannot contain control characters.");
        return normalized;
    }

    private static string? Optional(string? value, string field, int maximum)
    {
        var normalized = value?.Trim();
        if (string.IsNullOrEmpty(normalized)) return null;
        if (normalized.Length > maximum) throw new ArgumentException($"{field} must be no longer than {maximum} characters.");
        if (normalized.Any(char.IsControl)) throw new ArgumentException($"{field} cannot contain control characters.");
        return normalized;
    }
}
