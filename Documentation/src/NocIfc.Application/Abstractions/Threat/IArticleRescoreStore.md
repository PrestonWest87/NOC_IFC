# `IArticleRescoreStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IArticleRescoreStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IArticleRescoreStore.cs)

## Purpose

Persistence port for bounded, resumable historical article rescoring.

## Contract

The store counts rows without the requested method version, reads ID-ordered batches of at most 100 candidates, and applies each batch atomically. Updates change derived score fields only; source/article content, pin, boost, and story-group fields are not written. Unscored rows keep a null method version so they remain visible and retryable.
