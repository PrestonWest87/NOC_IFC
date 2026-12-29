# `IntrusiveMop`

**Source:** [`src/NocIfc.Domain/Reporting/IntrusiveMop.cs`](../../../../src/NocIfc.Domain/Reporting/IntrusiveMop.cs)

An Intrusive MOP (intrusive Method of Procedure) entered on the Infrastructure tab: `Id`, `WorkOrders`, `Summary`, `Level` (`Low`, `Medium`, or `High`), `Date` (the Central calendar date of the work, a `DateOnly`), `Description`, `CreatedBy` (username), `CreatedAtUtc`, and `SourceEmailId` (the Fiber Maintenance Notification it was added from, or null). Validated by [`IntrusiveMopCommands`](../../NocIfc.Application/Features/Reporting/IntrusiveMopCommands.md).
