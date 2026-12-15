# `GeoJsonFeedStatus`

**Source:** [`src/NocIfc.Domain/Regional/GeoJsonFeedStatus.cs`](../../../../src/NocIfc.Domain/Regional/GeoJsonFeedStatus.cs)

## Purpose

Carries the cached health and coverage metadata for one regional GeoJSON feed.

## Contract

The record reports update, attempt, and success times; last error/HTTP status/duration; retry-after time; feature count; and optional serialized coverage summary. It contains status metadata only, not the GeoJSON features themselves.
