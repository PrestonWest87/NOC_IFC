# `NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs)

[`DatabaseSeeder`](DatabaseSeeder.md) adds disposable demo data only when `DEMO_SEED_DATA` is true and each target table is empty:

- 15 synthetic hardware assets and 30 software names;
- Arkansas Resource Allocation sites, field technicians, and equipment. Pine Bluff Fiber Hut is Down; Fort Smith Fiber Hut is Degraded;
- 10 A/Z network orders and circuits for four carriers between those sites, created by `SeedDemoNetworkOrders`. The data includes reciprocal associations and some long IDs;
- 168 hours of `dashboard_metric_history` ending at the last full UTC hour, created by `SeedDemoMetricHistory`. The deterministic history includes a daily RSS rhythm with a news spike, stepped active-KEV counts, a storm system, and two short cloud incidents. It provides data for Operational trendlines.

Never enable demo seeding on a production database.
