using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Settings;

namespace NocIfc.Application.Features.FiberIncidents;

public sealed record InitialIncidentCrewGroupInput(
    int? CrewTypeId,
    int? CrewCount,
    IReadOnlyList<string?>? LeadNames,
    string? LeadName = null,
    string? Phone = null,
    string? Email = null);

public sealed record CreateFiberIncidentInput(
    DateTimeOffset? StartedAt,
    string? ALocation,
    string? ZLocation,
    string? StartSpliceId,
    string? EndSpliceId,
    string? OnSiteContactName,
    string? OnSiteContactPhone,
    string? OnSiteContactEmail,
    IReadOnlyList<int>? CircuitIds,
    IReadOnlyList<InitialIncidentCrewGroupInput>? InitialCrewGroups);

/// <summary>A trace without a write: READY with the route, INVALID with the reason, or UNVERIFIED when the source cannot confirm.</summary>
public sealed record FiberRoutePreview(string Status, string? Message, FiberNetworkRoute? Route);

public sealed class FiberIncidentCommands(
    IFiberIncidentStore incidents,
    IFiberNetworkProvider network,
    ISettingsReferenceDirectoryStore referenceDirectories)
{
    public async Task<FiberIncidentDetail?> GetAsync(int incidentId, CancellationToken cancellationToken)
    {
        if (incidentId <= 0)
        {
            throw new ArgumentException("incidentId must be a positive integer.");
        }
        return await incidents.GetAsync(incidentId, cancellationToken);
    }

    public async Task<FiberIncidentDetail> AddCircuitsAsync(
        int incidentId,
        IReadOnlyList<int>? circuitIds,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        if (incidentId <= 0)
        {
            throw new ArgumentException("incidentId must be a positive integer.");
        }
        if (circuitIds is null || circuitIds.Count == 0)
        {
            throw new ArgumentException("Select at least one Network Order/Circuit.");
        }

        var circuits = await ResolveCircuitSnapshotsAsync(circuitIds, cancellationToken);
        return await incidents.AddCircuitsAsync(incidentId, circuits, actor, cancellationToken);
    }

    public async Task<FiberIncidentDetail> CreateAsync(
        CreateFiberIncidentInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        var startedAt = input.StartedAt?.UtcDateTime
            ?? throw new ArgumentException("startedAt is required and must include a timezone offset.");
        var aLocation = Required(input.ALocation, "aLocation", 255);
        var zLocation = Required(input.ZLocation, "zLocation", 255);
        var startSpliceId = Required(input.StartSpliceId, "startSpliceId", 128);
        var endSpliceId = Required(input.EndSpliceId, "endSpliceId", 128);
        var contactName = SiteContactRules.NormalizeOptional("name", input.OnSiteContactName)
            ?? throw new ArgumentException("onSiteContactName is required.");
        var contactPhone = SiteContactRules.NormalizeOptional("phone", input.OnSiteContactPhone);
        var contactEmail = SiteContactRules.NormalizeOptional("email", input.OnSiteContactEmail);
        if (contactPhone is null && contactEmail is null)
        {
            throw new ArgumentException("Provide an on-site contact phone or email address.");
        }

        var circuits = await ResolveCircuitSnapshotsAsync(input.CircuitIds ?? [], cancellationToken);
        var now = DateTime.UtcNow;
        var initialCrewGroups = await NormalizeInitialCrewGroupsAsync(input.InitialCrewGroups ?? [], actor, now, cancellationToken);
        var trace = await network.TraceRouteAsync(new FiberRouteQuery(startSpliceId, endSpliceId), cancellationToken);
        if (trace.Failure is FiberNetworkFailure.InvalidRoute or FiberNetworkFailure.Disconnected or FiberNetworkFailure.Ambiguous)
        {
            throw new ArgumentException(RouteFailureMessage(trace.ErrorCode, startSpliceId, endSpliceId));
        }
        if (trace.Failure == FiberNetworkFailure.None && trace.Value is null)
        {
            throw new InvalidOperationException("The network provider returned a success status without a route.");
        }

        var route = trace.Succeeded ? trace.Value : null;
        var routeState = route is not null ? "READY" : "PENDING";
        if (route is not null)
        {
            ValidateRoute(route, startSpliceId, endSpliceId);
        }

        var incident = new FiberIncident(
            0,
            "ACTIVE",
            startedAt,
            aLocation,
            zLocation,
            startSpliceId,
            endSpliceId,
            contactName,
            contactPhone,
            contactEmail,
            routeState,
            route?.RetrievedAtUtc,
            route?.SourceRevision,
            null,
            null,
            null,
            now,
            actor.Id,
            now,
            null,
            null);
        var routeSnapshot = new IncidentRouteSnapshot(
            0,
            0,
            "INITIAL",
            startSpliceId,
            endSpliceId,
            routeState,
            route?.RetrievedAtUtc,
            route?.SourceRevision,
            route?.SourceLinkId,
            route?.SourceLinkName,
            route?.TotalMeasuredLengthM);

        return await incidents.CreateAsync(incident, circuits, initialCrewGroups, routeSnapshot, route, actor, cancellationToken);
    }

    /// <summary>Trace the endpoints exactly as creation does, so a bad pair is caught before the last wizard step.</summary>
    public async Task<FiberRoutePreview> PreviewRouteAsync(string? startSpliceId, string? endSpliceId, CancellationToken cancellationToken)
    {
        var start = Required(startSpliceId, "startSpliceId", 128);
        var end = Required(endSpliceId, "endSpliceId", 128);
        var trace = await network.TraceRouteAsync(new FiberRouteQuery(start, end), cancellationToken);
        if (trace.Failure is FiberNetworkFailure.InvalidRoute or FiberNetworkFailure.Disconnected or FiberNetworkFailure.Ambiguous)
        {
            return new("INVALID", RouteFailureMessage(trace.ErrorCode, start, end), null);
        }
        if (!trace.Succeeded)
        {
            return new("UNVERIFIED", "The fiber network source cannot confirm this route right now. The incident can still be created; its route stays pending.", null);
        }
        ValidateRoute(trace.Value!, start, end);
        return new("READY", null, trace.Value);
    }

    private async Task<IReadOnlyList<IncidentCircuitSnapshot>> ResolveCircuitSnapshotsAsync(
        IReadOnlyList<int> circuitIds,
        CancellationToken cancellationToken)
    {
        if (circuitIds.Count == 0)
        {
            return [];
        }
        if (circuitIds.Any(id => id <= 0) || circuitIds.Distinct().Count() != circuitIds.Count)
        {
            throw new ArgumentException("circuitIds must contain unique positive row ids.");
        }
        if (circuitIds.Count > 250)
        {
            throw new ArgumentException("At most 250 circuitIds may be selected.");
        }

        var records = await referenceDirectories.GetNetworkOrdersAsync(cancellationToken);
        var byId = records.ToDictionary(row => row.Id);
        var snapshots = new List<IncidentCircuitSnapshot>(circuitIds.Count);
        for (var index = 0; index < circuitIds.Count; index++)
        {
            if (!byId.TryGetValue(circuitIds[index], out var row))
            {
                throw new ArgumentException($"Network Order/Circuit row {circuitIds[index]} does not exist.");
            }
            snapshots.Add(new IncidentCircuitSnapshot(
                0,
                0,
                row.Id,
                row.CircuitNetworkOrderId,
                row.Company,
                row.ALocation,
                row.ZLocation,
                index));
        }
        return snapshots;
    }

    private async Task<IReadOnlyList<IncidentCrewGroup>> NormalizeInitialCrewGroupsAsync(
        IReadOnlyList<InitialIncidentCrewGroupInput> input,
        AuthenticatedUser actor,
        DateTime now,
        CancellationToken cancellationToken)
    {
        if (input.Count > 100)
        {
            throw new ArgumentException("At most 100 company/crew-type groups may be added when creating an incident.");
        }
        if (input.Count == 0) return [];

        var types = (await incidents.GetCrewTypesAsync(cancellationToken)).ToDictionary(type => type.Id);
        var crewGroups = new List<IncidentCrewGroup>(input.Count);
        var usedTypes = new HashSet<int>();
        for (var index = 0; index < input.Count; index++)
        {
            var item = input[index];
            var crewTypeId = item.CrewTypeId is > 0
                ? item.CrewTypeId.Value
                : throw new ArgumentException("crewTypeId must be a positive integer.");
            if (!usedTypes.Add(crewTypeId))
            {
                throw new ArgumentException("An incident may contain only one staffing group for each company/crew type.");
            }
            if (!types.TryGetValue(crewTypeId, out var crewType))
            {
                throw new ArgumentException($"crewTypeId {crewTypeId} does not identify a configured crew type.");
            }
            var contact = FiberIncidentStaffingRules.LeadContact(
                item.LeadName, item.Phone, item.Email, $"initialCrewGroups[{index}]");
            crewGroups.Add(new IncidentCrewGroup(
                0,
                0,
                crewType.Id,
                crewType.CompanyName,
                crewType.Name,
                FiberIncidentStaffingRules.CrewCount(item.CrewCount),
                FiberIncidentStaffingRules.LeadNames(item.LeadNames),
                null,
                null,
                null,
                null,
                null,
                now,
                actor.Id,
                now,
                actor.Id,
                contact.LeadName,
                contact.Phone,
                contact.Email));
        }
        return crewGroups;
    }

    internal static void ValidateRoute(FiberNetworkRoute route, string startSpliceId, string endSpliceId)
    {
        var spans = route.Spans.OrderBy(span => span.Sequence).ToArray();
        if (!string.Equals(route.StartSpliceId, startSpliceId, StringComparison.Ordinal)
            || !string.Equals(route.EndSpliceId, endSpliceId, StringComparison.Ordinal)
            || spans.Length == 0
            || spans.Any(span => string.IsNullOrWhiteSpace(span.Id)
                || span.Id.Length > 128
                || string.IsNullOrWhiteSpace(span.Name)
                || span.Name.Length > 255
                || string.IsNullOrWhiteSpace(span.FromNodeId)
                || span.FromNodeId.Length > 128
                || string.IsNullOrWhiteSpace(span.ToNodeId)
                || span.ToNodeId.Length > 128
                || span.Sequence <= 0
                || span.MeasuredLengthM is { } length && (!double.IsFinite(length) || length < 0))
            || spans.Select(span => span.Id).Distinct(StringComparer.Ordinal).Count() != spans.Length
            || spans.Select(span => span.Sequence).Distinct().Count() != spans.Length
            || !string.Equals(spans[0].FromNodeId, startSpliceId, StringComparison.Ordinal)
            || !string.Equals(spans[^1].ToNodeId, endSpliceId, StringComparison.Ordinal)
            || spans.Zip(spans.Skip(1)).Any(pair => !string.Equals(pair.First.ToNodeId, pair.Second.FromNodeId, StringComparison.Ordinal)))
        {
            throw new InvalidOperationException("The network provider returned an invalid or disconnected route for the requested endpoints.");
        }
    }

    internal static string RouteFailureMessage(string? errorCode, string startStationId, string endStationId) => errorCode switch
    {
        "fiber_route_splice_id_required" => "Enter both start and end station IDs.",
        "fiber_route_start_station_id_not_found" => $"Start station ID '{startStationId}' was not found among mapped subtype 1 splices or subtype 6 handholes. Check the map label or use the selected point's GlobalID.",
        "fiber_route_end_station_id_not_found" => $"End station ID '{endStationId}' was not found among mapped subtype 1 splices or subtype 6 handholes. Check the map label or use the selected point's GlobalID.",
        "fiber_route_start_station_id_ambiguous" => $"Start station ID '{startStationId}' matches multiple network points. Use the selected point's GlobalID.",
        "fiber_route_end_station_id_ambiguous" => $"End station ID '{endStationId}' matches multiple network points. Use the selected point's GlobalID.",
        "fiber_route_start_global_id_ambiguous" => $"Start GlobalID '{startStationId}' matches multiple network points. Check the source feature IDs.",
        "fiber_route_end_global_id_ambiguous" => $"End GlobalID '{endStationId}' matches multiple network points. Check the source feature IDs.",
        "fiber_route_start_unattached" => $"Start station ID '{startStationId}' resolves to a point, but no existing cable (status 101) endpoint exactly matches its Shape and SRID.",
        "fiber_route_end_unattached" => $"End station ID '{endStationId}' resolves to a point, but no existing cable (status 101) endpoint exactly matches its Shape and SRID.",
        "fiber_route_endpoints_are_identical" => $"Start station ID '{startStationId}' and end station ID '{endStationId}' resolve to the same point.",
        "fiber_route_disconnected" => $"No connected route exists through existing cables (status 101) between station IDs '{startStationId}' and '{endStationId}'.",
        "fiber_route_multiple_paths" => $"Multiple existing-cable routes of similar length (within 10%) connect station IDs '{startStationId}' and '{endStationId}', so the damaged path is unclear. Choose endpoints closer together, or add each section separately.",
        "fiber_route_intermediate_point_ambiguous" => "A junction on this route matches multiple splice/handhole points, so the topology is ambiguous.",
        _ => "The selected station IDs do not identify one connected route.",
    };

    private static string Required(string? value, string field, int maximum)
    {
        var normalized = value?.Trim();
        if (string.IsNullOrEmpty(normalized))
        {
            throw new ArgumentException($"{field} is required.");
        }
        if (normalized.Length > maximum)
        {
            throw new ArgumentException($"{field} must be no longer than {maximum} characters.");
        }
        if (normalized.Any(char.IsControl))
        {
            throw new ArgumentException($"{field} cannot contain control characters.");
        }
        return normalized;
    }

}
