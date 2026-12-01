# `AiopsRcaTicketTextGenerator`

**Source:** [`src/NocIfc.Application/Features/AIOps/AiopsRcaTicketTextGenerator.cs`](../../../../../src/NocIfc.Application/Features/AIOps/AiopsRcaTicketTextGenerator.cs)

## Purpose

Renders the shared plain-text automated communications outage ticket from a typed input snapshot.

## Formatting behavior

`Generate` writes district/site, Central-time trigger time, priority/root cause, affected domains, and numbered alert details. Missing/unparseable timestamps become `Unknown Time`/`Unknown`; supplied status text is sanitized, and times are converted through `America/Chicago`. This generator does not send email or mutate alerts.
