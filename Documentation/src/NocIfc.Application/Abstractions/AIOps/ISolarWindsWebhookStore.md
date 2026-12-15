# `ISolarWindsWebhookStore`

**Source:** [`src/NocIfc.Application/Abstractions/AIOps/ISolarWindsWebhookStore.cs`](../../../../../src/NocIfc.Application/Abstractions/AIOps/ISolarWindsWebhookStore.cs)

## Purpose

Persists a normalized SolarWinds event and its raw JSON payload.

## Contract

`PersistAsync` receives a parsed domain event, serialized raw payload, and UTC receipt time. The SQLite implementation resolves existing alerts for recovery events or inserts an alert and timeline entry for new events within one transaction.
