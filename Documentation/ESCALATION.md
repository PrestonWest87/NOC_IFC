# Tiered Alert Escalation

## Source and input window

The Worker runs `tiered_alert_escalation` through `TieredAlertEscalationCommands`. The command exits without delivery when `REMEDYFORCE_TICKET_EMAIL` is empty, loads active alerts from the previous 12 hours, builds site clusters/root causes, and evaluates each site's unresolved alerts.

Business hours are Monday–Friday, 06:00–20:00 `America/Chicago`, based on alert receipt time. Null timestamps are treated as after-hours.

## Rule tables

| Tier | Day wait | Day SLA/weight | Day page | After-hours wait | After-hours SLA/weight | After-hours page |
|---|---:|---|---:|---:|---|---:|
| P1 High | 0 min | 1 hour / 70 | No | 0 min | 1 hour / 70 | Yes |
| P1 Low | 0 min | 4 hours / 60 | No | 45 min | 4 hours / 60 | Yes |
| P2 High | 10 min | 2.5 hours / 50 | No | 30 min | 2.5 hours / 50 | No |
| P2 Low | 10 min | 4 hours / 40 | No | 45 min | 4 hours / 40 | No |
| P3 | 10 min | 8 hours / 30 | No | 45 min | 8 hours / 30 | No |
| P4 | 10 min | 24 hours / 20 | No | 60 min | 24 hours / 20 | No |
| P5 | 10 min | 72 hours / 10 | No | 120 min | 72 hours / 10 | No |

Each known tier has a five-hour ticket cooldown except P1 (one hour). Unknown/unmapped alert levels use a fallback 10-minute day or 30-minute after-hours ticket wait, no page, and a five-hour cooldown; generated tickets explicitly request management direction.

## Candidate selection and deduplication

`GetTier` reads normalized/source alert-level fields from raw SolarWinds JSON and maps P1–P5. For each site, ticket candidates exclude already-ticketed/dispatched alerts and nodes still on cooldown. Page candidates require an on-page rule, no prior page for that node/incident, and cooldown rules; already-ticketed alerts may bypass the routine site cooldown for an eligible P1 page.

Candidates are ordered by receipt time, then the target changes only when a later candidate has greater rule weight. A weight increase marks the selection as a cascade; cascade candidates are immediately due. Otherwise the configured tier wait applies. After-hours non-P1 tickets are suppressed for one hour after the site's last on-call page. That time is stored in `monitored_locations.last_escalation_ticket`, a legacy field name kept from the Python runtime; only page delivery sets it.

## Delivery order and destinations

The command builds the plain-text ticket from cluster/site context and sends it to Remedyforce. It marks the cluster ticketed only after a successful send; after-hours NOC notification is then sent when configured. On-page delivery runs separately for page-due targets: SWF/fiber-hut/fiber-cabinet nodes go to NOC, other nodes to ITNETWORK. Site contacts are appended as reference-only text. A page is marked sent only after successful delivery.

## Failure behavior

Missing Remedyforce destination returns zero deliveries. Missing page destinations skip paging without marking it sent. Email sender failures do not update ticket/page delivery markers, allowing later scheduled retries subject to cooldown and deduplication state. The Worker logs job exceptions and continues its scheduler loop.
