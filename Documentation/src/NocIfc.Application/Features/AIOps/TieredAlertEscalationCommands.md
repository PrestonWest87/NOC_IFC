# `TieredAlertEscalationCommands`

**Source:** [`src/NocIfc.Application/Features/AIOps/TieredAlertEscalationCommands.cs`](../../../../../src/NocIfc.Application/Features/AIOps/TieredAlertEscalationCommands.cs)

## Purpose

Runs the scheduled P1–P5 ticket and after-hours on-page escalation pipeline over active AIOps clusters.

## Decision flow

The job follows this sequence:

1. Exit if the configured Remedyforce ticket address is empty.
2. Load active alerts from the previous 12 hours and build site clusters and root causes.
3. Assign each alert to the day-shift rule (Monday–Friday, 06:00–20:00 Central) or an after-hours rule.
4. Select ticket and page targets by arrival time and escalation weight.

Cascade targets bypass the wait. Cooldown and previously-paged state suppress duplicates. P1 tickets can bypass the after-hours ticket cooldown rule.

Tickets are sent through the active email sender and alert rows are marked ticketed only after a successful send. After-hours notifications and ONPAGE use their configured destinations; fiber/SWF device/location hints route to NOC, others to ITNETWORK. Site contacts are inserted as reference text only. Rule tables, ticket body formatting, and delivery markers are defined in this file and `AiopsRcaTicketTextGenerator`.
