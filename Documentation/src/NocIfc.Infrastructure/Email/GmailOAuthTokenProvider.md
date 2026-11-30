# `NocIfc.Infrastructure/Email/GmailOAuthTokenProvider.cs`

**Source:** [`src/NocIfc.Infrastructure/Email/GmailOAuthTokenProvider.cs`](../../../../src/NocIfc.Infrastructure/Email/GmailOAuthTokenProvider.cs)

## Contract

`GmailOAuthTokenProvider.RefreshAsync(clientId, clientSecret, refreshToken, cancellationToken)` exchanges a saved refresh token at Google's HTTPS OAuth token endpoint and returns the access-token string used for SMTP XOAUTH2. The caller supplies an `HttpClient` with a ten-second timeout.

## Validation and failures

Missing client/secret/refresh token throws `GmailOAuthException` with a setup-specific message. The request uses form encoding and `grant_type=refresh_token`. The response is parsed as JSON; unsuccessful status maps known OAuth errors (`invalid_client`, `invalid_grant`, scope and policy errors) to operator-readable messages without returning response bodies or credentials. A successful response without `access_token` is also rejected.

Caller cancellation propagates. A timeout becomes a safe `GmailOAuthException`; HTTP and JSON errors are normalized to a generic connection/grant message. The provider does not cache access tokens, so every Gmail send refreshes immediately before SMTP authentication.

## Call chain

[`SqliteEmailSender`](SqliteEmailSender.md) calls this provider only when Gmail is the active profile, then passes the returned token to MailKit's OAuth2 SMTP mechanism.
