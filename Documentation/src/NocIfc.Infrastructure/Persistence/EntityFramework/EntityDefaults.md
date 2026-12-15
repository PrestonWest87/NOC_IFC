# `NocIfc.Infrastructure/Persistence/EntityFramework/EntityDefaults.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/EntityDefaults.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/EntityDefaults.cs)

Constructor defaults for the non-nullable value columns whose application default is not the CLR default: `users.is_active`, `operational_email_signatures.is_active`, `scheduler_job_config.enabled` (true), and `system_config.failed_login_alert_threshold`/`failed_login_alert_window_minutes` (5). EF cannot tell an unset bool/int from an explicit false/0 at save time, so these are set when the entity is constructed; an explicit assignment overrides them. `NonNullableValueDefaultsAreSetByConstructors` fails if `contracts/column_defaults.json` gains another such column without a constructor default here.
