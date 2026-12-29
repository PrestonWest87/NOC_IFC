# `IntelEntityExtractor`

**Source:** [`src/NocIfc.Application/Intelligence/Preprocessing/IntelEntityExtractor.cs`](../../../../../src/NocIfc.Application/Intelligence/Preprocessing/IntelEntityExtractor.cs)

## Purpose

Extracts stable identifiers and domain signals from source text for deduplication, grouping, and selection. It canonicalizes CVE IDs and tags validated IPv4 addresses, hostnames, SHA-256 values, OT/ICS terms, supported infrastructure/cloud organizations, named threat groups, and Arkansas mentions. Separate signal helpers classify OT/ICS, cloud, weather/hazard, known-exploited, and Arkansas evidence.

Extraction is deterministic pattern matching. Results are source-derived tags, not vulnerability validation, asset matching, geolocation, or a claim that a system is affected.
