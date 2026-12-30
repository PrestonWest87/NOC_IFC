# `OperationalEmailScheduleHistoryQueries`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailScheduleHistoryQueries.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailScheduleHistoryQueries.cs)

## Purpose

Provides bounded schedule, delivery-history/detail, source-selector, and cancellation queries.

## Behavior

List methods clamp results to 1–250. The maintenance source selector lists successfully sent Maintenance and Fiber Maintenance notifications for Maintenance Start, Maintenance Cancelled, and Maintenance Complete; grouped Fiber Maintenance batches appear once. Source methods use the catalog's allowed template keys. Cancellation rejects nonpositive IDs and maps store outcomes to `cancelled`, not-found, in-progress, or no-longer-scheduled responses; it does not cancel a send already being processed.
