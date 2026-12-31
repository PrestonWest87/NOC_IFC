# `IntrusiveMop`

**Source:** [`src/NocIfc.Domain/Reporting/IntrusiveMop.cs`](../../../../src/NocIfc.Domain/Reporting/IntrusiveMop.cs)

An Intrusive MOP is an intrusive Method of Procedure entered on the Infrastructure tab. It stores:

- `Id`, `WorkOrders`, `Summary`, and `Description`;
- `Level`: `Low`, `Medium`, or `High`;
- `Date`: the Central calendar date of the work, stored as `DateOnly`;
- `CreatedBy` (username) and `CreatedAtUtc`;
- `SourceEmailId`: the Fiber Maintenance Notification it came from, or null.

[`IntrusiveMopCommands`](../../NocIfc.Application/Features/Reporting/IntrusiveMopCommands.md) validates these values.
