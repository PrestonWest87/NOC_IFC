# `IncidentArtifact.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentArtifact.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentArtifact.cs)

Current KMZ archive state for an incident: bounded bytes, filename/media type, byte count/checksum, generation time, and network-source revision. `UNAVAILABLE`/`FAILED` states contain no partial bytes; retries replace only the artifact row, not closed incident or restoration state.
