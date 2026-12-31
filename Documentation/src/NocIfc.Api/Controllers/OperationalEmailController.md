# `NocIfc.Api/Controllers/OperationalEmailController.cs`

**Source:** [`src/NocIfc.Api/Controllers/OperationalEmailController.cs`](../../../../src/NocIfc.Api/Controllers/OperationalEmailController.cs)

## Route and authorization

Base `/api/v1/operational-email`; class requires `page.operational-email`, which covers templates, drafts, schedules, and history. `POST /send` also requires `email.operational.send`; `POST /schedule` and `DELETE /scheduled/{id}` require `email.operational.schedule`. Shared template-default edits and signature administration require `email.templates.manage`.

## Endpoints

`GET templates`, `GET reference-data?include_onpage=...`, and `GET signatures` load composer catalog/reference data. `PUT templates/{templateKey}` permits only administrators and a whitelisted default field map. `GET signatures/manage`, `POST/PUT/DELETE signatures` are admin-only and map name/body/active/default errors to 400/404.

`POST send` parses an exact JSON allowlist, supports template fields and up to five attachments, and delegates snapshot/routing/render/delivery to `OperationalEmailSendCommands`; validation errors return 422. `POST schedule` requires a nested schedule object, rejects unknown keys, requires ISO-8601 offset/Z for one-time timestamps, extracts scheduling fields, and passes the remaining compose body to the same command.

`GET scheduled`, `GET history`, and source selectors (`maintenance-notices`, `fiber-outages`) enforce 1–250 page limits. `DELETE scheduled/{id}` maps missing to 404 and in-progress/non-cancellable state to 409. `GET history/{deliveryId}` returns sent/failed content and recipients (including BCC) only under the Operational Email page authorization.

## Boundary validation

`ReadSendInput` rejects unsupported top-level/template attachment keys, caps template fields at 40 and attachments at five, requires attachment filename/base64, and type-checks JSON text/integers/booleans before application validation. `ReadScheduleInput` only accepts schedule type/time/weekday/timezone and requires explicit timezone for one-time timestamps. These are HTTP parsing bounds; MIME rendering, recipient routing, circuit grouping, immutable snapshots, and recurrence rules remain in application/persistence layers.

See [Operational Email API](../../../reference/API.md), [`OperationalEmailSendCommands`](../../NocIfc.Application/Features/OperationalEmail/OperationalEmailSendCommands.md), and [`SqliteOperationalEmailStore`](../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalEmailStore.md).
