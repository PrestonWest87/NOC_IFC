# `AuditLogContracts`

**Source:** [`src/NocIfc.Api/Contracts/AuditLogContracts.cs`](../../../../src/NocIfc.Api/Contracts/AuditLogContracts.cs)

`AuditPageVisitRequest` accepts only page, route, and optional tab identifiers/permission metadata; unknown JSON properties are rejected. `AuditLogPageResponse` maps the retained audit entries and `next_before_id` cursor. Event details are returned as JSON text and rendered by the UI as text, never HTML.
