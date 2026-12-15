# `IAiSmtpSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IAiSmtpSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IAiSmtpSettingsStore.cs)

## Purpose

Provides persisted AI/SMTP settings to provider-aware LLM and email features.

## Contract

`GetAsync` returns the effective profile data used by server-side senders. `GetSavedLlmApiKeyForProviderAsync` is a narrow secret lookup for connection tests. `SaveAsync` persists only validated update fields; secret-safe response shaping belongs to API contracts.
