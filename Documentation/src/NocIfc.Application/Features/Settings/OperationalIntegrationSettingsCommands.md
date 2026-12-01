# `OperationalIntegrationSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/OperationalIntegrationSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/OperationalIntegrationSettingsCommands.cs)

## Purpose

Resolves and validates notification destinations, Elastic endpoint/security settings, and crime alert contacts.

## Behavior

`GetAsync` returns effective database overrides/environment fallbacks and source metadata, exposing only whether the Elastic key is configured. `SaveAsync` accepts only recognized provided fields, normalizes bounded recipient lists and HTTP(S) Elastic URLs without credentials/query/fragment, validates timeout/result limits, and records the actor through the store. The Elastic key is write-only and is used by `GetElasticClientSettingsAsync` for runtime client construction.
