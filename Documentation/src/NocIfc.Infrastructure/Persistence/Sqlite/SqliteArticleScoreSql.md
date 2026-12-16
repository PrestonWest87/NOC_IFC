# `SqliteArticleScoreSql`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteArticleScoreSql.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteArticleScoreSql.cs)

## Purpose

Shared SQL predicates for article priority consumers. They distinguish `scored` from `uncertain`/`legacy`/`unscored` rows and define WATCH-or-higher, HIGH-or-CRITICAL, CRITICAL, LOW, and triage visibility filters.

Dashboard/enrichment and risk paths use the relevant status-qualified predicate rather than treating an old numeric score as a current-method assessment. `SqliteDangerZoneStore` uses scored-low and uncertain-below-50 rules for the short retention window; legacy/unscored rows follow the longer retention limit.
