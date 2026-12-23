using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Abstractions.FiberIncidents;

public interface IFiberIncidentStore
{
    Task<IReadOnlyList<FiberIncidentBoardRecord>> GetActiveBoardAsync(CancellationToken cancellationToken);

    Task<IReadOnlyList<IncidentCompany>> GetCompaniesAsync(CancellationToken cancellationToken);

    Task<IReadOnlyList<IncidentCrewType>> GetCrewTypesAsync(CancellationToken cancellationToken);

    Task<IncidentCompany> CreateCompanyAsync(IncidentCompany company, AuthenticatedUser actor, CancellationToken cancellationToken);

    Task<IncidentCompany> UpdateCompanyAsync(IncidentCompany company, AuthenticatedUser actor, CancellationToken cancellationToken);

    Task DeleteCompanyAsync(int companyId, AuthenticatedUser actor, CancellationToken cancellationToken);

    Task<IncidentCrewType> CreateCrewTypeAsync(IncidentCrewType crewType, AuthenticatedUser actor, CancellationToken cancellationToken);

    Task<IncidentCrewType> UpdateCrewTypeAsync(IncidentCrewType crewType, AuthenticatedUser actor, CancellationToken cancellationToken);

    Task DeleteCrewTypeAsync(int crewTypeId, AuthenticatedUser actor, CancellationToken cancellationToken);

    Task<FiberIncidentDetail> AssignCrewGroupAsync(
        int incidentId,
        int crewTypeId,
        int crewCount,
        IReadOnlyList<string> leadNames,
        string? leadName,
        string? phone,
        string? email,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<FiberIncidentDetail> UpdateCrewGroupAsync(
        int incidentId,
        int crewGroupId,
        int crewCount,
        IReadOnlyList<string> leadNames,
        string? leadName,
        string? phone,
        string? email,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<FiberIncidentDetail> UpdateCrewGroupMilestoneAsync(
        int incidentId,
        int crewGroupId,
        string milestone,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);

    Task<FiberIncidentDetail> AddCircuitsAsync(
        int incidentId,
        IReadOnlyList<IncidentCircuitSnapshot> circuits,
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
        IReadOnlyList<IncidentCrewGroup> initialCrewGroups,
        IncidentRouteSnapshot initialRoute,
        FiberNetworkRoute? route,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);
}
