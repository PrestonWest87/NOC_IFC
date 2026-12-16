using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Abstractions.FiberIncidents;

public interface IFiberIncidentStore
{
    Task<IReadOnlyList<FiberIncidentBoardRecord>> GetActiveBoardAsync(CancellationToken cancellationToken);

    Task<IReadOnlyList<IncidentCrewIdentity>> GetCrewIdentitiesAsync(CancellationToken cancellationToken);

    Task<IncidentCrewIdentity> CreateCrewIdentityAsync(
        IncidentCrewIdentity crew,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<IncidentCrewIdentity> UpdateCrewIdentityAsync(
        IncidentCrewIdentity crew,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    /// <summary>Throws InvalidOperationException when the crew was ever assigned: assignments keep it as their source.</summary>
    Task DeleteCrewIdentityAsync(int crewIdentityId, AuthenticatedUser actor, CancellationToken cancellationToken);

    Task<IReadOnlyList<ActiveCrewAssignment>> GetActiveCrewAssignmentsAsync(CancellationToken cancellationToken);

    Task<FiberIncidentDetail> AssignCrewAsync(
        int incidentId,
        int crewIdentityId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<FiberIncidentDetail> UpdateCrewMilestoneAsync(
        int incidentId,
        int assignmentId,
        string milestone,
        DateTime milestoneAtUtc,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<FiberIncidentDetail> AddRouteAsync(
        int incidentId,
        IncidentRouteSnapshot route,
        FiberNetworkRoute networkRoute,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<FiberIncidentDetail> RestoreRangeAsync(
        int incidentId,
        int routeSnapshotId,
        string startSpliceId,
        string endSpliceId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<FiberIncidentDetail> AddNoteAsync(
        int incidentId,
        string body,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<IncidentCommunicationDetail>> GetCommunicationsAsync(
        int incidentId,
        CancellationToken cancellationToken);

    Task<IncidentCommunicationDetail?> GetCommunicationAsync(
        int incidentId,
        int communicationId,
        CancellationToken cancellationToken);

    Task<IncidentCommunicationDetail> CreateCommunicationAsync(
        IncidentCommunication communication,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<IncidentCommunicationDetail> UpdateCommunicationAsync(
        int incidentId,
        IncidentCommunication communication,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<IncidentCommunicationDelivery>> BeginCommunicationSendAsync(
        int incidentId,
        int communicationId,
        IReadOnlyList<IncidentCommunicationDelivery> deliveries,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<IncidentCommunicationDetail> CompleteCommunicationDeliveryAsync(
        int incidentId,
        int communicationId,
        int communicationDeliveryId,
        string status,
        int? operationalEmailId,
        int? deliveryId,
        DateTime? sentAtUtc,
        string? failureDetail,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<FiberIncident>> GetHistoryAsync(int? beforeId, int limit, CancellationToken cancellationToken);

    Task<IncidentArtifact?> GetArtifactAsync(int incidentId, CancellationToken cancellationToken);

    Task<FiberIncidentDetail> CloseIncidentAsync(
        int incidentId,
        DateTime expectedUpdatedAtUtc,
        bool confirmUnrestored,
        string? closureReason,
        string closureBrief,
        DateTime closedAtUtc,
        IncidentArtifact artifact,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<IncidentArtifact> SaveArtifactRetryAsync(
        int incidentId,
        IncidentArtifact artifact,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task RecordArtifactRetryUnavailableAsync(
        int incidentId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<FiberIncidentDetail?> GetAsync(int incidentId, CancellationToken cancellationToken);

    Task<FiberIncidentDetail> CreateAsync(
        FiberIncident incident,
        IReadOnlyList<IncidentCircuitSnapshot> circuits,
        IReadOnlyList<IncidentCrewIdentity> initialCrewIdentities,
        IncidentRouteSnapshot initialRoute,
        FiberNetworkRoute? route,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);
}
