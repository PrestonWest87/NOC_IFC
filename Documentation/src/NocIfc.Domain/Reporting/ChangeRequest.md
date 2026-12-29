# `ChangeRequest`

**Source:** [`src/NocIfc.Domain/Reporting/ChangeRequest.cs`](../../../../src/NocIfc.Domain/Reporting/ChangeRequest.cs)

A planned change from the Helix change calendar: `DisplayId` (`CRQ` and 12 digits), `Summary` (the change title), `Status` (the Helix ticket status), `RiskLevel` (1–5), and the optional scheduled window `StartUtc`/`EndUtc`. Parsed by [`HelixChangeCalendarCsv`](../../NocIfc.Application/Features/Reporting/HelixChangeCalendarCsv.md).
