# `CrimeDataCertificatePolicy`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Threat/CrimeDataCertificatePolicy.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Threat/CrimeDataCertificatePolicy.cs)

## Purpose

TLS validation for the Little Rock CAD feed used by [`CrimeDataSyncClient`](CrimeDataSyncClient.md). The provider serves an expired leaf certificate on `web.littlerock.state.ar.us`. Rather than disable validation, this policy accepts exactly that one certificate and validates everything else normally.

## Behavior

`CreateHandler()` returns an `HttpClientHandler` whose callback is `Validate`. The API and Worker register it as the primary handler of the `CrimeDataSyncClient` typed `HttpClient` (`Program.cs` in each host).

A certificate is accepted when:

1. The platform reports no errors, **or**
2. All of these hold: the host is `web.littlerock.state.ar.us` (case-insensitive); the leaf's SHA-256 fingerprint equals the pinned value; the only error class is `RemoteCertificateChainErrors`; and every chain status is `NotTimeValid` (expiry only, no trust or revocation problem).

A missing certificate or chain is rejected. Any other host, fingerprint, or chain problem fails the request, and the crime sync records it as a provider error.

## Considerations

- **Temporary exception.** The source marks this as a shortcut: delete the pin when the provider renews its certificate. A renewed certificate has a different fingerprint, so it is validated normally and the pin has no effect.
- **Disarm path is unreachable in production.** `ShouldAcceptCertificate` disarms the pin after it sees a valid certificate for the CAD host, but `Validate` returns `true` for a valid certificate before calling it. Also, `IHttpClientFactory` builds a new handler (and policy instance) each time it recycles handlers. In practice the pin stays active; this is harmless because it matches only the one expired certificate.
