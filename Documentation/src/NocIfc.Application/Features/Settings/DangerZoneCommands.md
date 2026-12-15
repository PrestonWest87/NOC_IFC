# `DangerZoneCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/DangerZoneCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/DangerZoneCommands.cs)

## Purpose

Maps explicit UI model names to an allowlisted set of administrative SQLite operations.

## Behavior and safety boundary

Single-record deletion accepts only `Keyword`, `FeedSource`, and `SavedReport`; users and roles are deliberately excluded so their safeguards in `UserAdminCommands`/`RoleCommands` (last administrator, built-in roles, session revocation) cannot be bypassed. Single-record deletion and multi-table clearing reject unknown names; table identifiers are never accepted directly from request input. Specialized methods clear crime/weather/timeline/active-alert sets. `RunDatabaseMaintenanceAsync` supplies current UTC time to the store. API filters enforce administrator/action grants before these methods run.
