# Operations

Use the guide for the environment you are changing. The development stack and production stack use separate Compose projects and SQLite data directories. Do not point development at production data.

| Task | Guidance |
|---|---|
| Start or configure the development stack | [Getting Started](../guides/GETTING_STARTED.md), [environment reference](../config/env_example.md) |
| Deploy the production Compose topology | [Deployment](DEPLOYMENT.md) |
| Check service health, schedules, and operational settings | [Operations Reference](OPERATIONS_REFERENCE.md), [Scheduler](../reference/SCHEDULER.md) |
| Back up, upgrade, restore, or recover data | [Maintenance](MAINTENANCE.md), [Migration Compatibility](../reference/MIGRATION_COMPATIBILITY.md) |
| Diagnose a service or integration problem | [Troubleshooting](TROUBLESHOOTING.md) |
| Configure or diagnose SolarWinds delivery | [Webhook Guide](WEBHOOK.md) |

Before a migration, restore, release, or destructive operation, create and verify a backup. Production-only checks must be performed by an authorized operator.
