# `CrimeDataCertificatePolicy`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Threat/CrimeDataCertificatePolicy.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Threat/CrimeDataCertificatePolicy.cs)

## Purpose

Applies standard platform TLS chain and hostname validation to the CAD and ArcGIS HTTPS requests used by [`CrimeDataSyncClient`](CrimeDataSyncClient.md). The CAD endpoint now uses `web.littlerock.gov`; the former `web.littlerock.state.ar.us` hostname presents a certificate whose SAN no longer matches.

## Behavior

`CreateHandler()` returns an `HttpClientHandler` whose validation callback accepts only certificates for which the platform reports `SslPolicyErrors.None`. The API and Worker register it as the primary handler for the typed `CrimeDataSyncClient` `HttpClient`.

Any missing certificate, hostname mismatch, untrusted or expired chain, or other TLS policy error is rejected. The callback logs the hostname, policy error flags, and chain status through the sanitized logger. No certificate pin or expiry exception remains.
