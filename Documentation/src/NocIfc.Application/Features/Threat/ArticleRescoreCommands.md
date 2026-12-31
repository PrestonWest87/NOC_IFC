# `ArticleRescoreCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/ArticleRescoreCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/ArticleRescoreCommands.cs)

## Purpose

Runs the opt-in method-version migration for retained articles through `IArticleRescoreStore`.

`DryRunAsync` reports candidate, legacy, and unscored counts without writing data.

`ApplyAsync` requires explicit maintenance confirmation. It reads current keyword/feed settings and processes ID-ordered batches of 100 rows in separate store transactions.

The command preserves the prior effective score once in `legacy_score` and keeps new manual boosts. It uses `unknown` reliability when the historical display source cannot be mapped to exactly one current feed. It does not change source or article content, date, category, pin, keyword, or story-group fields. Unscored results remain pending for retry.

`NocIfc.Migrator rescore-articles --apply --maintenance-confirmed` returns nonzero while any row remains unscored or pending. A verified backup and stopped API/Worker/Webhook writers are operator prerequisites.
