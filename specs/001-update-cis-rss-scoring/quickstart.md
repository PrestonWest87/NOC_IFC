# Quickstart: CIS and RSS Scoring Validation

This guide validates contextual article scoring, source completeness, shared CIS levels, and safe historical rescoring. Use synthetic fixtures or a disposable SQLite copy; do not point the rescore command at the live `data-dev` or `data-dev-c` database.

## Prerequisites

- .NET SDK 10.0.100 and Node.js 22 for the frontend production build.
- A disposable SQLite database for any data-changing rescore check.
- A verified backup and stopped API, Worker, and Webhook writers before any maintenance rescore.

## Automated checks

From the repository root:

```bash
dotnet test NocIfc.sln
dotnet test NocIfc.sln --filter FullyQualifiedName~EntityFrameworkMigrationTests
```

From `web/`:

```bash
npm run build
```

Validate Compose configuration without starting services:

```bash
docker compose config
```

Expected: all tracked QA tests pass; fresh and upgraded SQLite migration cases include the additive scoring fields; the web production build and Compose configuration succeed.

## Required behavioral scenarios

1. **Context and bands**: Score a relevant KEV/asset scenario, an unrelated keyword mention, an old report, and a healthy low-impact item. Confirm the explanation shows distinct factors; verify bands at 39/40, 49/50, and 79/80. A keyword match alone does not produce `high` or `critical`.
2. **Feed reliability and empty results**: Import a feed with `reliability_tier=unknown`, then `high`; confirm an omitted tier on a legacy CSV preserves the current tier and an explicit `unknown` resets it. A successful poll with `items_seen=0` reports `empty`; a failed poll reports `error` or `degraded`, not `empty`.
3. **Article availability and uncertainty gate**: Force a scorer failure for one article while another feed succeeds. Confirm the failed article remains accessible through the Unscored view, is not used as high-confidence risk evidence, and does not stop the other feed from being ingested. Confirm an uncertain article alone cannot raise a CIS level, while distinct-publisher corroboration or a separate exact advisory/asset match can qualify it.
4. **Cross-feed story grouping**: Add articles sharing a CVE, same-category titles at the 90% normalized-title `TitleRatio` boundary within 24 hours, a near-miss below the boundary, an over-128-character non-identical title, and an unrelated article. Confirm only the qualifying matches share a group, each group contributes once, only distinct publisher hosts add corroboration, and no article row or pin is deleted.
5. **CIS component rules and roll-up**: Run all 30+ reference cases covering every Global Cyber/Physical and Internal C/L rule, manual/hybrid mode, countermeasure value, and score boundary. Confirm each score maps to exactly one GREEN/BLUE/YELLOW/ORANGE/RED level; Global shows cyber, physical, overall, and C/L/S/N values; Internal requires a version-aware asset correlation; Unified uses the more severe available component and reports partial status for stale/missing inputs.
6. **Brief integrity**: Generate Global, Internal, and Unified briefs. Confirm the deterministic CIS block matches the corresponding risk assessment, generated prose cannot change it, healthy-empty sources do not mark it missing, and a failed/partial generation leaves the last successful brief intact.
7. **Rescore recovery**: Seed a disposable database with scored, pinned, boosted, unscored, and feed-unmapped legacy articles. Run a dry run, apply a rescore, stop it between batches, then rerun. Confirm `legacy_score` retains the exact prior effective value; each completed row has the expected base/effective score, status, method version, assessment time, and bounded explanation; unmapped historical source quality is `unknown`; content, source, publication date, category, and pins are unchanged; and new boosts remain separate and capped.

## Disposable rescore command

After creating a disposable database with the test fixtures, point `DATABASE_URL` at that file. For example, from the repository root:

```bash
DATABASE_URL="sqlite:////tmp/noc-ifc-cis-rescore.db" dotnet run --project src/NocIfc.Migrator -- rescore-articles --dry-run
DATABASE_URL="sqlite:////tmp/noc-ifc-cis-rescore.db" dotnet run --project src/NocIfc.Migrator -- rescore-articles --apply --maintenance-confirmed
```

The dry run must not write. The apply command requires a verified pre-run backup and all writer hosts stopped. Its summary reports processed, scored, uncertain, unscored, and remaining rows; exit code 2 means at least one row remains retryable. Repeating it after interruption is safe and processes only unfinished or older-version rows.

## Final review

Before implementation is considered complete:

- Verify authorization still protects RSS settings and article boost/pin actions.
- Exercise fresh and upgraded databases using disposable SQLite files; do not edit the EF baseline or adoption snapshot.
- Update the relevant RSS, Dashboard, API, database, data-flow, migration, and operations documents under `Documentation/`.
- Run `git diff --check` and inspect `git status` to ensure local-only `tests/` and unrelated work are untouched.
