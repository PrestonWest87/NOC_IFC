# `ThreatArticle`

**Source:** [`src/NocIfc.Domain/Threat/ThreatArticle.cs`](../../../../src/NocIfc.Domain/Threat/ThreatArticle.cs)

## Purpose

Carries a persisted intelligence article and the page/detail projections used by dashboards, Threat Telemetry, and report generation.

## Contract

`ThreatArticle` includes title/link/summary/date/source, effective score and optional `ArticleScoreAssessment`, category/keywords, pin and bubble state, story grouping, full content, AI BLUF, ingestion time, and enrichment status/attempt/error fields. Optional values are nullable to preserve historical rows. `ThreatArticlePage` adds total/page metadata; `ThreatArticleDetail` adds weighted keyword matches, total keyword score, and IOC rows.
