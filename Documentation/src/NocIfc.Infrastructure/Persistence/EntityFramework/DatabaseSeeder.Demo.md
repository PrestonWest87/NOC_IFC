# `NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs)

The disposable demo stages of [`DatabaseSeeder`](DatabaseSeeder.md), run only when `DEMO_SEED_DATA` is true and each target table is empty: 15 synthetic hardware assets and 30 software names; Arkansas sites, field techs, and equipment for Resource Allocation; 10 A/Z network orders and circuits across four carriers between those sites (`SeedDemoNetworkOrders`, reciprocal associations, some long IDs); and 168 hours of `dashboard_metric_history` ending at the last full UTC hour (`SeedDemoMetricHistory`: a daily RSS rhythm with a news spike, stepped active-KEV counts, a storm system, and two short cloud incidents; deterministic), so the Operational trendlines have data. Never enable it on a production database.
