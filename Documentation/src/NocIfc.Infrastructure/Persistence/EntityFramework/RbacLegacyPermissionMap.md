# `RbacLegacyPermissionMap`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/RbacLegacyPermissionMap.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/RbacLegacyPermissionMap.cs)

## Purpose

The frozen conversion from pre-RBAC grant strings to permission IDs used by the `ConvertToRoleBasedAccess` migration and its preflight in `DatabaseMigrator`. It is a code constant, not read from the live catalog, so the migration's result never changes. Never edit it after the migration ships; later catalog changes need their own migration.

## Contents

- `Rows`: legacy key → permission ID. One key may map to several IDs (`Operational Email` → page, send, schedule); `Resource Management` → `page.resources`.
- `RetiredLegacyKeys`: stored strings that already granted nothing (`Action: Train ML Model`, `Tab: Settings -> ML Training`); dropped and counted instead of stopping the migration. Extend it from the operator's production inventory before cutover if needed.
- `AdministratorRoleNames`: `admin`, `administrator` (case-insensitive) — roles that carried full access by name.
- `ToSqlValues`, `ToSqlList`: render rows for the migration SQL with single quotes escaped.

`PermissionCatalogTests` verify every target exists in the catalog and every legacy label is mapped. See [Migration Compatibility](../../../../reference/MIGRATION_COMPATIBILITY.md#role-based-access-conversion).
