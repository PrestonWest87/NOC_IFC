# Feature Specification: Role-Based Access Control Rewrite

**Feature Branch**: `dev-perms`

**Created**: 2026-12-10

**Status**: Draft

**Input**: User description: "Rewrite the NOC IFC permissions system as proper role-based access control (RBAC), per /Users/clayton/dev/noc-ifc-permissions-rewrite-plan.md. Users can hold multiple roles; effective grants are the union. Permissions get stable IDs (e.g. aiops.alerts.acknowledge) with the current strings kept as display labels and a fixed legacy-key mapping. The administrator role-name override is replaced by a system.admin permission, and the 34 administrator-only endpoints become named, grantable permissions. Page grants only open pages; abilities such as Operational Email send/schedule become separate permissions, migrated so no existing role loses access. Site-type scoping and entry ownership remain as scoped rules, enforced through one ASP.NET Core policy-based authorization path shared by HTTP, WebSocket, and application commands. Constraints: the Python main release must still start on an adopted database (additive schema), old backups must restore with conversion, and migration must never leave zero system.admin holders."

**Applicable constitution principles**: I (Operational Integrity and Data Preservation), II (Authorization at Every Server Boundary), IV (Explicit Contracts and Compatibility), V (Verifiable Changes and Operational Observability).

## Clarifications

### Session 2026-12-10

- Q: Must the previous (Python `main`) release keep running on the upgraded database? → A: No. `main` will be replaced by `dev`; production cutover migrates a copy of the production database with the new release, then hot-swaps it once migrations are current. The untouched original database is the rollback path.
- Q: What happens to the old role storage (per-role grant lists and the per-user role name) after conversion? → A: Convert into new role-permission and role-assignment data, then remove the old grant lists and the per-user role name in the same migration.
- Q: When a user holds roles with different site types, which sites apply? → A: The union: every site type allowed by any of the user's roles, independent of which role granted each permission.
- Q: How finely are administrator-only operations split? → A: One permission per functional area (about 10), not per operation.
- Q: Should denied authorization attempts be recorded, and where? → A: In the application log only (user, permission, route/message); the audit table records role and assignment changes.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Upgrade without losing or gaining access (Priority: P1)

An operator upgrades an existing installation. Every user can do exactly what they could do before the upgrade: no one loses access to a page, tab, action, or site, and no one gains access they did not have. At least one account still has full administrative access.

**Why this priority**: Every other story depends on a safe conversion of existing roles. A failed conversion locks operators out of a live NOC tool or silently widens access.

**Independent Test**: Take a copy of an existing database, record every user's allowed operations, upgrade it, and confirm the allowed operations are identical for every user and that at least one account holds full administrative access.

**Acceptance Scenarios**:

1. **Given** an existing database with built-in and custom roles, **When** it is upgraded, **Then** each user's set of allowed operations is unchanged.
2. **Given** a role that had the Operational Email page before the upgrade, **When** it is upgraded, **Then** the role can still view, send, and schedule operational email.
3. **Given** an existing database, **When** it is upgraded, **Then** at least one active account holds full administrative access, or the upgrade stops with a clear error and leaves the database unchanged.
4. **Given** a copy of the production database at its current migration level, **When** the new release migrates it during cutover, **Then** the migration completes without operator edits and the original database file is left untouched for rollback.
5. **Given** a backup taken before the upgrade, **When** it is restored on the new release, **Then** its roles are converted the same way and access is unchanged.

---

### User Story 2 - Delegate administrative tasks without full admin (Priority: P1)

An administrator lets a trusted operator manage email template defaults, contact directories, or network orders without making that operator a full administrator.

**Why this priority**: Today these tasks are only available to full administrators, which forces over-granting on a tool that sends external email and controls backups.

**Independent Test**: Grant a non-administrator role a single former admin-only permission (for example, managing email template defaults) and confirm the holder can do that task and nothing else that was previously admin-only.

**Acceptance Scenarios**:

1. **Given** a role holding only the "manage email template defaults" permission among former admin-only tasks, **When** a holder edits a template default, **Then** the edit succeeds.
2. **Given** the same role, **When** a holder attempts to replace the contact directory or start a restore, **Then** the request is denied and the response names the missing permission.
3. **Given** any former administrator-only task, **When** an administrator views the role editor, **Then** that task appears as a separately grantable permission with a description.

---

### User Story 3 - Assign several roles to one user (Priority: P2)

An administrator gives a user the "analyst" role plus a narrow "email sender" role instead of cloning the analyst role into a new combined role.

**Why this priority**: Removes role explosion and keeps role definitions small and auditable, but the system is usable without it.

**Independent Test**: Assign two roles to one user and confirm the user can perform every operation allowed by either role and nothing else.

**Acceptance Scenarios**:

1. **Given** a user holding roles A and B, **When** the user performs an operation granted only by B, **Then** it succeeds.
2. **Given** a user holding roles A and B, **When** role B is removed from the user, **Then** operations granted only by B are denied without the user signing in again.
3. **Given** the user directory, **When** an administrator views a user, **Then** all of the user's roles are shown.

---

### User Story 4 - Separate opening a page from acting on it (Priority: P2)

An administrator gives a supervisor read-only access to Operational Email history without the ability to send or schedule messages.

**Why this priority**: Sending external email is a high-impact action that is currently implied by page access.

**Independent Test**: Grant a role only the Operational Email page and confirm its holders can open the page and read history but cannot send, schedule, or cancel messages.

**Acceptance Scenarios**:

1. **Given** a role with the Operational Email page but no send permission, **When** a holder tries to send, **Then** the request is denied and the send controls are hidden.
2. **Given** the same role, **When** a holder opens message history, **Then** the history is shown.

---

### User Story 5 - Consistent decisions everywhere (Priority: P3)

An operator sees the same allow/deny result whether they act through a page, the live board connection, or a scheduled or background path that acts on their behalf.

**Why this priority**: Consistency prevents gaps where one path allows what another denies; it is mostly internal value.

**Independent Test**: For a sample of operations reachable through both a request and the live board connection, confirm the same user receives the same decision on each path.

**Acceptance Scenarios**:

1. **Given** a user without the dispatch permission, **When** they send a dispatch update over the live board connection, **Then** it is rejected the same way the equivalent page request is rejected.
2. **Given** a user limited to certain site types, **When** they act on an alert at a site outside those types through any path, **Then** the action is denied.

### Edge Cases

- A user's roles are all removed: the user can sign in but can open only personal account settings.
- An administrator tries to remove full administrative access from the last account holding it: the change is rejected.
- A role grants a permission ID that is not in the current catalog (for example after a downgrade or a restored backup): the unknown grant is ignored for decisions, kept in storage, and reported to administrators.
- A stored grant string is neither mapped nor listed as retired: the upgrade stops and names the string instead of silently dropping it. Strings on the frozen retired list (grants that no longer do anything today) are dropped and counted in the migration log.
- A delegated role editor tries to grant a permission or site type they do not hold: the change is rejected (existing rule, preserved).
- A user holds two roles with different site-type scopes: effective scope is the union of both roles' site types and applies to every permission the user holds.
- A role named "admin" or "administrator" no longer grants anything by name alone; only its granted permissions count.
- A restore of a backup taken on the new release is followed by a restore of a pre-upgrade backup: both end with correctly converted roles.

## Requirements *(mandatory)*

### Functional Requirements

**Catalog and identifiers**

- **FR-001**: Every permission MUST have a stable identifier and a display label; abilities (catalog action entries) also have a group and a description, and a tab's group is its page. The current permission strings MUST remain as the display labels.
- **FR-002**: The system MUST include a fixed, complete mapping from every legacy permission string to its new identifier(s); one legacy string MAY map to several identifiers when an ability is split.
- **FR-003**: Renaming a permission's display label MUST NOT require changing any stored role data.

**Administrator access**

- **FR-004**: Full administrative access MUST be granted by a permission, not by a role's name.
- **FR-005**: Every operation that is currently restricted to administrators MUST be covered by a grantable permission scoped to its functional area: facility locations, email contacts, network orders & circuits, internal assets, email template defaults, resource home base, AI/SMTP & LLM settings, backup & restore, danger zone, and the legacy administrator API. Granting full administrative access itself remains limited to holders of full administrative access.
- **FR-006**: The system MUST reject any change (role edit, role removal from a user, user deactivation, role deletion) that would leave no active account holding full administrative access.

**Roles and assignment**

- **FR-007**: A user MUST be able to hold zero or more roles; effective permissions and site-type scope MUST be the union across the user's roles.
- **FR-008**: Changes to a user's roles or to a role's grants MUST take effect for that user's next request and live connection message without requiring sign-in again.
- **FR-009**: Existing delegation limits MUST be preserved: a delegated role editor cannot grant permissions or site types they do not hold, cannot assign elevated roles, and cannot edit roles that hold full administrative access.

**Page vs. ability separation**

- **FR-010**: A page permission MUST only allow opening the page and reading its content; state-changing operations MUST each require an ability permission.
- **FR-011**: Operational Email MUST have separate permissions for viewing, sending, and scheduling/cancelling, and template-default management MUST be its own permission.

**Scoped rules**

- **FR-012**: Site-type scoping MUST continue to filter site-scoped data and reject site-scoped changes outside the user's effective site types, on every path.
- **FR-013**: Entry ownership rules (for example, editing one's own shift-log entry vs. managing others') MUST continue to apply unchanged.

**Enforcement**

- **FR-014**: All authorization decisions for page requests, live connection messages, and operations run on a user's behalf MUST be made by one shared decision path so the same user and operation always produce the same result.
- **FR-015**: A denied request MUST keep the session and identify the missing permission by identifier and label; an unauthenticated request MUST be distinguished from a denied one (existing behavior).
- **FR-016**: The interface MUST receive the user's effective permission identifiers and use them only for visibility; the server remains authoritative.

**Migration and compatibility**

- **FR-017**: The upgrade MUST convert every existing role so each user's allowed operations are identical before and after, including granting split abilities to roles that held the original grant.
- **FR-018**: The upgrade MUST run as part of the new release's normal migration step so a copy of the production database can be brought fully current before hot-swap; compatibility with the previous (Python) release is not required.
- **FR-018a**: After conversion, the role-permission and role-assignment data MUST be the only stored source of access; the legacy per-role grant lists and per-user role name MUST be removed in the same migration.
- **FR-019**: Restoring a backup created before the upgrade MUST apply the same conversion.
- **FR-020**: The upgrade MUST stop with a clear error, leaving the database unchanged, if conversion would leave no account with full administrative access or if any stored grant string is neither mapped nor listed as retired.
- **FR-021**: Role and role-assignment changes MUST be recorded in the audit log with actor, target, and the permissions added or removed.
- **FR-023**: Authorized users MUST be able to delete a custom role with a dedicated permission (`identity.roles.delete`), separate from editing roles. Deletion MUST be refused while any user is assigned the role or a pending invitation names it, for built-in roles the system recreates at startup, and (for non-administrators) for roles with full administrative access; it MUST be audited. (Added 2026-12-10 at user request.)
- **FR-024**: Role creation MUST be a step-by-step dialog: name, pages, then for each selected page its tabs and the actions that affect it, then remaining permissions and site types, ending with a summary the user reviews before the role is created. Every step MUST offer cancel, which discards the draft. (Added 2026-12-10 at user request.)
- **FR-022**: Every denied authorization decision MUST be written to the application log with the user, the missing permission identifier, and the route or live-connection message; denials MUST NOT be written to the audit log.

### Key Entities

- **Permission**: A catalog entry with a stable identifier, display label, group, description, and kind (page, tab, or ability). Includes the full-administrative-access permission.
- **Legacy Key Mapping**: A fixed record from each pre-upgrade permission string to one or more permission identifiers.
- **Role**: A named set of permission identifiers and site types. Has no special meaning by name.
- **Role Assignment**: Links a user to a role; a user may have many. Replaces the legacy single role name stored on the user.
- **Effective Access**: The union of permission identifiers and site types across a user's roles, used for every decision.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On a copy of the live-shaped database, 100% of users have identical allowed operations before and after upgrade.
- **SC-002**: 100% of formerly administrator-only operations are covered by one of the ten area permissions, each grantable to a non-administrator role without granting any other area.
- **SC-003**: Zero operations are decided by checking a role's name.
- **SC-004**: An administrator can give a user a combined set of abilities from two existing roles in under one minute without creating a new role.
- **SC-005**: For every protected operation reachable through more than one path, the same user receives the same decision on each path in automated tests.
- **SC-006**: A copy of the production database migrates to current in one unattended run, and a pre-upgrade backup restores on the new release with access unchanged.
- **SC-007**: No upgrade, restore, or administrative change leaves the system with zero accounts holding full administrative access.

## Assumptions

- Full administrative access implies every permission and every site type, matching today's administrator behavior.
- The existing permission catalog file remains the single canonical source and gains identifiers rather than being replaced by a second file.
- Report-library sharing keeps its current behavior; per-object sharing is out of scope.
- Out of scope: attribute rule engines, relationship-based sharing, external policy services, time-based or expiring grants.
