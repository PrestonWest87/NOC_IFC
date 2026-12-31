# `InfrastructureMopRequest`

**Source:** [`src/NocIfc.Api/Contracts/InfrastructureMopRequest.cs`](../../../../src/NocIfc.Api/Contracts/InfrastructureMopRequest.cs)

Request body for `POST /dashboard/infrastructure-mops`. The JSON fields are `work_orders`, `summary`, `level`, `date`, `description`, and optional `source_email_id`.

The date is a Central calendar date in `YYYY-MM-DD` form. `source_email_id` links a MOP added from a Fiber Maintenance suggestion to the source Operational Email record. This DTO does not validate field content; [`IntrusiveMopCommands`](../../NocIfc.Application/Features/Reporting/IntrusiveMopCommands.md) applies the command rules and the controller maps request validation errors. See the [API operation](../../../reference/API.md#post-dashboardinfrastructure-mops).
