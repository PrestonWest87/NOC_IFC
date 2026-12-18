using NocIfc.Domain.FiberIncidents;

namespace NocIfc.Application.Abstractions.FiberIncidents;

public interface IFiberIncidentArtifactWriter
{
    IncidentArtifact BuildKmz(FiberIncidentDetail incident);
}
