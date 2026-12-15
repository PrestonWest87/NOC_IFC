# `TieredAlertEscalationCommands`

**Source:** [`src/NocIfc.Application/Features/AIOps/TieredAlertEscalationCommands.cs`](../../../../../src/NocIfc.Application/Features/AIOps/TieredAlertEscalationCommands.cs)

## Purpose

Runs the scheduled P1–P5 ticket and after-hours on-page escalation pipeline over active AIOps clusters.

## Decision flow

The job exits when the configured Remedyforce ticket address is empty. It loads active alerts from the previous 12 hours, builds site clusters/root causes, maps each alert to day-shift (Mon–Fri 06:00–20:00 Central) or after-hours rule, and selects ticket/page targets by arrival time and escalation weight. Cascade targets bypass wait; cooldown and previously-paged state suppress duplicates. P1 tickets can bypass the after-hours ticket cooldown rule.

Tickets are sent through the active email sender and alert rows are marked ticketed only after a successful send. After-hours notifications and ONPAGE use their configured destinations; fiber/SWF device/location hints route to NOC, others to ITNETWORK. Site contacts are inserted as reference text only. Rule tables, ticket body formatting, and delivery markers are defined in this file and `AiopsRcaTicketTextGenerator`.
