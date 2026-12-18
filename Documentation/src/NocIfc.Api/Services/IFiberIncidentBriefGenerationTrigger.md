# `IFiberIncidentBriefGenerationTrigger.cs`

**Source:** [`src/NocIfc.Api/Services/IFiberIncidentBriefGenerationTrigger.cs`](../../../../src/NocIfc.Api/Services/IFiberIncidentBriefGenerationTrigger.cs)

API-layer port for starting a fiber incident AI brief without coupling the closure application command to API background-task infrastructure. `DashboardBriefGenerationState` implements it. `FiberIncidentsController.Close` invokes the trigger only after the closure command returns successfully, then includes the generation ID in the close response; the close permission authorizes this automatic start. Manual generation continues through the separately permissioned endpoint.
