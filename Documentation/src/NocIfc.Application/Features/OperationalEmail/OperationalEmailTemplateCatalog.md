# `OperationalEmailTemplateCatalog`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCatalog.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCatalog.cs)

## Purpose

Defines 13 catalog entries: 11 established workflow templates, a separate Fiber Maintenance Notification, and Fiber Incident Update for the incident-scoped sender.

Registry order is display order. It groups the templates by workflow:

- Maintenance Notification, Fiber Maintenance Notification, Maintenance Start, Maintenance Cancelled, and Maintenance Complete;
- Outage — Request Technician Dispatch;
- Fiber Outage, Fiber Outage Follow-up, Fiber Outage Resolution, and Fiber Outage ONPAGE;
- After-Hours ONPAGE;
- Morning Report.

## Contract

Each definition supplies field keys/labels, required/max-length/options/input-widget data, default subject/body, visible To/Cc/Bcc/attachment capabilities, linked-source template keys, an `OperationalEmailRouting` value, a `CircuitScopedBcc` flag, and autofill/live-source flags.

`Routing` defines how To/Cc/Bcc are chosen: `Manual`, `ToOnly`, `OnpageDirectory`, `CompanyContacts`, `FiberOutage`, `FiberFollowUp`, or `MaintenanceFollowUp`. `ToIsGlobalSender` is true for Fiber Outage and its follow-ups. `CircuitScopedBcc` marks templates whose BCC recipients see only the circuits assigned to their own Fiber-contact company.

`LinkedEditableFields` lists the fields an operator may change when a follow-up fans out from a grouped source. It applies to Maintenance Cancelled, Maintenance Complete, Fiber Outage Update, and Fiber Outage Resolution. Maintenance Cancelled exposes only its required reason. Maintenance Start exposes no editable fields. Every other field is inherited from the source message.

Fiber Incident Update uses manual recipients. The incident communication command invokes it, groups and snapshots recipients by company, then calls the shared sender. Defaults are seeded only when missing; saved user defaults remain authoritative.
