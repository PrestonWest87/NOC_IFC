# `ShiftLogbookCommands`

**Source:** [`src/NocIfc.Application/Features/Logbook/ShiftLogbookCommands.cs`](../../../../../src/NocIfc.Application/Features/Logbook/ShiftLogbookCommands.cs)

## Purpose

Applies role/date ownership, write validation, soft-delete authorization, and source-grounded handoff generation for Shift Logbook.

## Read/write rules

Non-administrators see only their role; without History tab access they are restricted to the current America/Chicago day. Entry content is required and capped at 20,000 characters; shift period is one of Morning/Afternoon/Evening/No Shift. Custom dates are interpreted in Central time and stored as UTC.

## Summary flow

Shift/full-day/week summaries query at most 200 entries. Full-day/week requests exclude generated summaries. LLM input is marked untrusted, each log is truncated for context, all map/reduce calls must succeed, and incomplete/failure output falls back to a deterministic source-only summary. A five-minute total timeout bounds LLM work; sanitized provider errors are added to the fallback notice when available. `autoAppend` writes the final summary with generator attribution.

## Delete/restore

The entry owner, a user with `Action: Manage Shift Logs`, or an administrator can toggle soft-delete state. Missing/forbidden outcomes return a result record instead of throwing, allowing the controller to preserve the established response shape.
