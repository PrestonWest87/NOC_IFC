# `NocIfc.Api/Controllers/RecoveryEmailController.cs`

**Source:** [`src/NocIfc.Api/Controllers/RecoveryEmailController.cs`](../../../../src/NocIfc.Api/Controllers/RecoveryEmailController.cs)

## Routes

Shares `/api/v1/auth` with `AuthenticationController`:

- `GET verify-recovery-email?token=` is public. Invalid/expired capability returns structured 400; valid capability marks the approved address verified and returns success.
- `POST request-recovery-email` requires a resolved authenticated user, submits the user's proposed address, and returns `pending_approval`. If eligible verified reviewers exist, it queues a reviewer notice. If none exist, the response explains the missing-reviewer condition; administrator bootstrap guidance references `DEFAULT_ADMIN_EMAIL`, applied by the `migrate` service.
- `POST resend-recovery-email-verification` requires authentication, sends only for an approved pending request, and returns 409 for missing/cooldown/conflicting state.

Verification URLs use the saved public application URL, then `PUBLIC_APP_URL`, then local default. Messages are sent through `IEmailSender` after the response completes ([`DeferredEmail.SendPlainTextAfterResponse`](../Services/DeferredEmail.md)); failures are logged, not returned to the user. Commands own address validation, capability hashing/expiry, reviewer selection, cooldown, and transaction logic. The middleware's public route list includes only the verification GET, not the authenticated request/resend routes.
