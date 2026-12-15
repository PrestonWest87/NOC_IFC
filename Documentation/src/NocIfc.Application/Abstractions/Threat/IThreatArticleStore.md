# `IThreatArticleStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IThreatArticleStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IThreatArticleStore.cs)

## Purpose

Read/write port for article browsing and the authorized pin, score, and BLUF actions.

## Contract

Read methods cover pinned/live/internal-risk articles, filtered pagination, detail, and ID selection. Mutation methods persist a BLUF, toggle a pin, or apply a bounded score boost. Request validation, permissions, category filters, and response shaping remain in application/API layers.
