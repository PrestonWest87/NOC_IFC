# `IncidentKmzWriter.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/FiberIncidents/IncidentKmzWriter.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/FiberIncidents/IncidentKmzWriter.cs)

Creates a root-level `doc.kml` KMZ from saved section and point GeoJSON using `XmlWriter`/`ZipArchive`. Only line, multiline, and point geometries with finite in-range WGS 84 coordinates are accepted; a bounded stream caps output at 20 MiB. The archive contains incident/span/provenance fields but no contact or recipient values, and returns a SHA-256 snapshot to the application.
