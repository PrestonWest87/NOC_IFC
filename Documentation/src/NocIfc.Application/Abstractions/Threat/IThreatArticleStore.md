# `IThreatArticleStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IThreatArticleStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IThreatArticleStore.cs)

## Purpose

Read/write port for article browsing and the authorized pin, score, and BLUF actions.

## Contract

Read methods cover pinned/live/internal-risk articles, filtered pagination (including explicit Unscored/legacy rows), detail, and ID selection with `ArticleScoreAssessment`. Mutation methods persist a BLUF, toggle a pin, or apply a bounded manual boost while updating the effective score. Request validation, permissions, category filters, and response shaping remain in application/API layers.
