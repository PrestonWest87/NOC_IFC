# Source-Documentation Maintenance Standard — `dev-c`

## Purpose

The active code reference is Markdown under `Documentation/src/` and `Documentation/web/src/`. Each active C# source file has a source-linked page that explains its purpose, public contracts, behavior/invariants, side effects, errors, persistence/provider boundaries, and callers. Frontend pages are concise; backend feature, persistence, security, and transport pages carry the deeper operational detail.

Retained host-side Python modules under `src/core/` and `src/models/` are documented under `Documentation/src/host-python/`. Individual QA/test files, CLI scripts, and migration revision scripts are intentionally excluded; their workflow contracts belong in test/maintenance/migration guides.

## Writing rules

1. **Code is authoritative.** Read the complete source file and its callers before writing or updating its page. Do not copy signatures/defaults from a historical Python implementation into C# documentation.
2. **Document why behavior matters.** Explain validation boundaries, state transitions, transaction/lock ownership, retry/fallback behavior, permissions/site scope, timezone semantics, data retention, and external side effects. Avoid transcribing trivial statements or adding unverified line numbers.
3. **Name the observable contract.** For controllers, document method/path, required grants, DTO behavior, and error status. For persistence/providers, document reads/writes, transaction boundaries, bounds, idempotency, and what happens on failure. For UI, describe state/API/permission interactions.
4. **Separate historical from active behavior.** Label retained migration/backup compatibility and conversion records as such. Removed Python API/Worker/Webhook/service files must not be presented as active source.
5. **Keep the mirror complete.** The page path mirrors the source path under `Documentation/src/` or `Documentation/web/src/` and uses the source basename with `.md`. Each source change updates its page and any affected API/schema/scheduler/flow/operations guides in the same change.
6. **Protect secrets and customer data.** Examples may use placeholders only. Describe secret-presence behavior, not secret values.

## Review checklist

- Does the source link resolve to the intended file?
- Are every public type/action and relevant helper captured, with behavior and edge cases that are not obvious from names?
- Are authorization, site scope, body/response limits, persistence, error mapping, and external calls described at the enforcement boundary?
- Do related abstraction/implementation/caller pages and high-level guides link to each other accurately?
- Are historical plans clearly marked and unrelated working notes preserved unchanged?
- Do local Markdown links and `git diff --check` pass?

The documentation index is [`README.md`](README.md); current coverage is checked in [`DOCUMENTATION_AUDIT.md`](DOCUMENTATION_AUDIT.md).
