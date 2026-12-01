# `NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs)

The disposable demo inventory stage of [`DatabaseSeeder`](DatabaseSeeder.md): 15 synthetic hardware assets and 30 software names, inserted only when `DEMO_SEED_DATA` is true and the corresponding inventory table is empty. Never enable it on a production database.
