using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.FiberIncidents;

public sealed record IncidentCompanyInput(string? Name);

public sealed record IncidentCrewTypeInput(
    string? Name,
    string? LeadName = null,
    string? Phone = null,
    string? Email = null);

public sealed class IncidentCrewTypeValidationException(IReadOnlyList<string> fields, string message)
    : ArgumentException(message)
{
    public IReadOnlyList<string> Fields { get; } = fields;
}

public sealed record IncidentCrewGroupInput(
    int? CrewTypeId,
    int? CrewCount,
    IReadOnlyList<string?>? LeadNames);

public sealed record UpdateIncidentCrewGroupInput(
    int? CrewCount,
    IReadOnlyList<string?>? LeadNames);

public sealed class FiberIncidentUnavailableException(string errorCode)
    : Exception("The fiber network data source is not currently available.")
{
    public string ErrorCode { get; } = errorCode;
}

public sealed class FiberIncidentResponseCommands(
    IFiberIncidentStore incidents,
    IFiberNetworkProvider network)
{
    private static readonly string[] CrewGroupMilestones = ["DISPATCHED", "ON_SITE", "WORK_STARTED", "WORK_COMPLETED", "RELEASED"];

    public Task<IReadOnlyList<IncidentCompany>> GetCompaniesAsync(CancellationToken cancellationToken) =>
        incidents.GetCompaniesAsync(cancellationToken);

    public async Task<IncidentCompany> CreateCompanyAsync(
        IncidentCompanyInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;
        var name = FiberIncidentStaffingRules.Required(input.Name, "name", 128);
        return await incidents.CreateCompanyAsync(new IncidentCompany(0, name, now, actor.Id, now, actor.Id, []),
            actor, cancellationToken);
    }

    public async Task<IncidentCompany> UpdateCompanyAsync(
        int companyId,
        IncidentCompanyInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(companyId, "companyId");
        var existing = (await incidents.GetCompaniesAsync(cancellationToken)).FirstOrDefault(company => company.Id == companyId)
            ?? throw new KeyNotFoundException("Company not found.");
        return await incidents.UpdateCompanyAsync(existing with
        {
            Name = FiberIncidentStaffingRules.Required(input.Name, "name", 128),
            UpdatedAtUtc = DateTime.UtcNow,
            UpdatedBy = actor.Id,
        }, actor, cancellationToken);
    }

    public Task DeleteCompanyAsync(int companyId, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        Positive(companyId, "companyId");
        return incidents.DeleteCompanyAsync(companyId, actor, cancellationToken);
    }

    public async Task<IncidentCrewType> CreateCrewTypeAsync(
        int companyId,
        IncidentCrewTypeInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(companyId, "companyId");
        if (!(await incidents.GetCompaniesAsync(cancellationToken)).Any(company => company.Id == companyId))
        {
            throw new KeyNotFoundException("Company not found.");
        }
        input = NormalizeCrewTypeInput(input);
        var now = DateTime.UtcNow;
        return await incidents.CreateCrewTypeAsync(
            new IncidentCrewType(0, companyId, "", input.Name!, now, actor.Id, now, actor.Id,
                input.LeadName, input.Phone, input.Email), actor, cancellationToken);
    }

    public async Task<IncidentCrewType> UpdateCrewTypeAsync(
        int companyId,
        int crewTypeId,
        IncidentCrewTypeInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(companyId, "companyId");
        Positive(crewTypeId, "crewTypeId");
        var existing = (await incidents.GetCrewTypesAsync(cancellationToken)).FirstOrDefault(type => type.Id == crewTypeId)
            ?? throw new KeyNotFoundException("Crew type not found.");
        if (existing.CompanyId != companyId) throw new KeyNotFoundException("Crew type not found.");
        input = NormalizeCrewTypeInput(input);
        return await incidents.UpdateCrewTypeAsync(existing with
        {
            Name = input.Name!,
            LeadName = input.LeadName,
            Phone = input.Phone,
            Email = input.Email,
            UpdatedAtUtc = DateTime.UtcNow,
            UpdatedBy = actor.Id,
        }, actor, cancellationToken);
    }

    public async Task DeleteCrewTypeAsync(
        int companyId,
        int crewTypeId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(companyId, "companyId");
        Positive(crewTypeId, "crewTypeId");
        var type = (await incidents.GetCrewTypesAsync(cancellationToken)).FirstOrDefault(candidate => candidate.Id == crewTypeId);
        if (type is null || type.CompanyId != companyId) throw new KeyNotFoundException("Crew type not found.");
        await incidents.DeleteCrewTypeAsync(crewTypeId, actor, cancellationToken);
    }

    public async Task<FiberIncidentDetail> AssignCrewGroupAsync(
        int incidentId,
        IncidentCrewGroupInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(incidentId, "incidentId");
        var crewTypeId = input.CrewTypeId is > 0 ? input.CrewTypeId.Value
            : throw new ArgumentException("crewTypeId must be a positive integer.");
        var crewCount = FiberIncidentStaffingRules.CrewCount(input.CrewCount);
        var leadNames = FiberIncidentStaffingRules.LeadNames(input.LeadNames);
        if (!(await incidents.GetCrewTypesAsync(cancellationToken)).Any(type => type.Id == crewTypeId))
        {
            throw new KeyNotFoundException("Crew type not found.");
        }
        return await incidents.AssignCrewGroupAsync(incidentId, crewTypeId,
            crewCount, leadNames, actor, cancellationToken);
    }

    public Task<FiberIncidentDetail> UpdateCrewGroupAsync(
        int incidentId,
        int crewGroupId,
        UpdateIncidentCrewGroupInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(incidentId, "incidentId");
        Positive(crewGroupId, "crewGroupId");
        return incidents.UpdateCrewGroupAsync(incidentId, crewGroupId,
            FiberIncidentStaffingRules.CrewCount(input.CrewCount), FiberIncidentStaffingRules.LeadNames(input.LeadNames),
            actor, cancellationToken);
    }

    public Task<FiberIncidentDetail> RecordCrewGroupMilestoneAsync(
        int incidentId,
        int crewGroupId,
        string? milestone,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        Positive(incidentId, "incidentId");
        Positive(crewGroupId, "crewGroupId");
        var normalized = FiberIncidentStaffingRules.Required(milestone, "milestone", 32).ToUpperInvariant();
        if (!CrewGroupMilestones.Contains(normalized, StringComparer.Ordinal))
        {
            throw new ArgumentException("milestone must be DISPATCHED, ON_SITE, WORK_STARTED, WORK_COMPLETED, or RELEASED.");
        }
        return incidents.UpdateCrewGroupMilestoneAsync(incidentId, crewGroupId, normalized, actor, cancellationToken);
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
            throw new ArgumentException(FiberIncidentCommands.RouteFailureMessage(trace.ErrorCode, start, end));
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

    private static IncidentCrewTypeInput NormalizeCrewTypeInput(IncidentCrewTypeInput input)
    {
        var name = NormalizeRequiredCrewTypeName(input.Name);
        var leadName = NormalizeCrewTypeOptional("name", "leadName", input.LeadName);
        var phone = NormalizeCrewTypeOptional("phone", "phone", input.Phone);
        var email = NormalizeCrewTypeOptional("email", "email", input.Email);
        if (phone is null && email is null)
        {
            throw new IncidentCrewTypeValidationException(
                ["phone", "email"], "Enter at least a phone number or an email address.");
        }
        return new IncidentCrewTypeInput(name, leadName, phone, email);
    }

    private static string NormalizeRequiredCrewTypeName(string? value)
    {
        try
        {
            return FiberIncidentStaffingRules.Required(value, "name", 128);
        }
        catch (ArgumentException exception)
        {
            throw new IncidentCrewTypeValidationException(["name"], exception.Message);
        }
    }

    private static string? NormalizeCrewTypeOptional(string ruleField, string inputField, string? value)
    {
        try
        {
            return SiteContactRules.NormalizeOptional(ruleField, value);
        }
        catch (ArgumentException exception)
        {
            throw new IncidentCrewTypeValidationException([inputField], exception.Message);
        }
    }

}
