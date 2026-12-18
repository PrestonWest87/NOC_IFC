namespace NocIfc.Api.Services;

/// <summary>Starts a saved AI brief generation for a fiber incident outside the request thread.</summary>
public interface IFiberIncidentBriefGenerationTrigger
{
    Guid StartFiberIncident(int incidentId);
}
