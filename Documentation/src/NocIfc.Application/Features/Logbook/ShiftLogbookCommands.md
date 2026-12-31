# `ShiftLogbookCommands`

**Source:** [`src/NocIfc.Application/Features/Logbook/ShiftLogbookCommands.cs`](../../../../../src/NocIfc.Application/Features/Logbook/ShiftLogbookCommands.cs)

## Purpose

Applies role/date ownership, write validation, soft-delete authorization, and source-grounded handoff generation for Shift Logbook.

## Read/write rules

Users without `logbook.roles.all` can read, summarize, and write one of their own roles at a time. The requested role is used if they hold it; otherwise, the command uses their first role. Users with `logbook.roles.all`, including administrators, may use any role or `All`.

Without History tab access, users are limited to the current America/Chicago day. Entry content is required and limited to 20,000 characters. Shift period must be Morning, Afternoon, Evening, or No Shift. The command interprets custom dates in Central time and stores them as UTC.

## Summary flow

Shift/full-day/week summaries query at most 200 entries. Full-day/week requests exclude generated summaries. Each entry, map summary, and final log digest is delimited as untrusted data; each log is bounded and batches are sized from discovered model limits (245,760 input/16,384 output fallback). Output-limit continuations are stitched; all map/reduce calls must succeed, and incomplete/failure output falls back to a deterministic source-only summary that is explicitly marked as a fallback. A five-minute total timeout accommodates multi-batch generation; provider failure messages are surfaced with the fallback. Nginx allows six minutes specifically for this endpoint. `autoAppend` writes the final summary with generator attribution.

## Delete/restore

The entry owner, a user with `logbook.entries.manage`, or an administrator can toggle soft-delete state. Missing/forbidden outcomes return a result record instead of throwing, allowing the controller to preserve the established response shape.
