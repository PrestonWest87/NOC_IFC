# `IElasticEventSource`

**Source:** [`src/NocIfc.Application/Abstractions/Elastic/IElasticEventSource.cs`](../../../../../src/NocIfc.Application/Abstractions/Elastic/IElasticEventSource.cs)

## Purpose

Fetches high-severity Elasticsearch events for the local SIEM cache.

## Contract

`SearchHighSeverityAsync` receives resolved Elastic settings and a UTC time cutoff. The integration implementation handles credentials, TLS, pagination, and HTTP behavior; callers store normalized results through the Threat Hunting store.
