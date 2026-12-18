# `ArticleRescoreCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/ArticleRescoreCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/ArticleRescoreCommands.cs)

## Purpose

Runs the opt-in method-version migration for retained articles through `IArticleRescoreStore`.

`DryRunAsync` reports candidate/legacy/unscored counts without writes. `ApplyAsync` requires explicit maintenance confirmation, reads current keyword/feed settings, and applies ID-ordered batches of 100 rows in separate store transactions. It preserves the prior effective score once in `legacy_score`, retains new manual boosts, uses `unknown` reliability when the historical display source cannot be mapped to exactly one current feed, and changes no source/article content, date, category, pin, keyword, or story-group fields. Unscored results remain pending for retry.

`NocIfc.Migrator rescore-articles --apply --maintenance-confirmed` returns nonzero while any row remains unscored or pending. A verified backup and stopped API/Worker/Webhook writers are operator prerequisites.
