# `OperationalEmailTemplateCatalog`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCatalog.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCatalog.cs)

## Purpose

Defines the 12 established Operational Email templates plus Fiber Incident Update, used by the incident-scoped sender. Registry order is the display order and groups the operational templates by workflow: Maintenance Notification, Fiber Maintenance Notification, Maintenance Start, Maintenance Cancelled, Maintenance Complete; Outage — Request Technician Dispatch; Fiber Outage, Fiber Outage Follow-up, Fiber Outage Resolution, Fiber Outage ONPAGE; After-Hours ONPAGE; Morning Report.

## Contract

Each definition supplies field keys/labels/required/max-length/options/input widgets, default subject/body, visible To/Cc/Bcc/attachment capabilities, linked-source template keys, an `OperationalEmailRouting` value, a `CircuitScopedBcc` flag, and autofill/live-source flags. `Routing` names how To/Cc/Bcc are chosen (`Manual`, `ToOnly`, `OnpageDirectory`, `CompanyContacts`, `FiberOutage`, `FiberFollowUp`, `MaintenanceFollowUp`); `ToIsGlobalSender` is true for Fiber Outage and its follow-ups. `CircuitScopedBcc` marks templates whose BCC recipients see only circuits of their own Fiber-contact company. `LinkedEditableFields` lists the fields an operator may change when a follow-up fans out across a grouped source (Maintenance Cancelled, Maintenance Complete, Fiber Outage Update and Resolution); Maintenance Cancelled exposes only its required reason, Maintenance Start has none, and every other field is inherited from each source message. Fiber Incident Update uses manual recipients and is invoked by the incident communication command, which company-groups and snapshots its recipients before calling the shared sender. Defaults are seeded only when missing; saved user defaults remain authoritative.
