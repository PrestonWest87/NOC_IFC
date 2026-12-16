# `IFiberIncidentArtifactWriter.cs`

**Source:** [`src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentArtifactWriter.cs`](../../../../../src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentArtifactWriter.cs)

Builds a KMZ only from an incident detail snapshot and returns a ready/unavailable/failed `IncidentArtifact` value. The infrastructure writer uses standard .NET XML/ZIP support and enforces the 20 MiB boundary; it does not persist or mutate incident state.
