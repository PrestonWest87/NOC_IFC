# `SolarWindsWebhookEvent`

**Source:** [`src/NocIfc.Domain/AIOps/SolarWindsWebhookEvent.cs`](../../../../src/NocIfc.Domain/AIOps/SolarWindsWebhookEvent.cs)

## Purpose

Is the normalized SolarWinds event passed from the webhook parser to the persistence use case.

## Contract

It carries node/IP/severity/alert level/event type/status, a resolution flag, normalized device type/site, and bounded details. Signature checking and JSON parsing happen in the Webhook host; this record is transport-independent and contains no raw payload.
