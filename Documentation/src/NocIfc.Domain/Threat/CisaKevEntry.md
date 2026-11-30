# `CisaKevEntry`

**Source:** [`src/NocIfc.Domain/Threat/CisaKevEntry.cs`](../../../../src/NocIfc.Domain/Threat/CisaKevEntry.cs)

## Purpose

Represents one CISA Known Exploited Vulnerabilities catalog row, shared by ingestion, persistence, reporting, and risk-analysis features.

## Contract

| Field | Meaning |
|---|---|
| `Id` | Local SQLite row ID; providers use `0` before insert. |
| `CveId`, `Vendor`, `Product`, `VulnerabilityName` | Source catalog identifiers and labels. |
| `DateAdded` | Date CISA added the CVE to the catalog. |
| `Description`, `RequiredAction`, `DueDate` | Source-provided summary, remediation action, and deadline. |
