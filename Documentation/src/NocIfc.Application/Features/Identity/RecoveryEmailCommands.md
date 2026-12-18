# `RecoveryEmailCommands`

**Source:** [`src/NocIfc.Application/Features/Identity/RecoveryEmailCommands.cs`](../../../../../src/NocIfc.Application/Features/Identity/RecoveryEmailCommands.cs)

## Purpose

Orchestrates user recovery-email requests, reviewer decisions, mailbox verification, and resend links.

## Flow

- `SubmitAsync` normalizes a single email, stores display and normalized forms, then finds active verified reviewers with `Action: Approve Recovery Email Changes` plus Users & Roles access.
- `ReviewAsync` bounds the reason to 1,000 characters, creates a random token only for approval, and passes only its hash to storage. The raw token is returned for one-time email delivery.
- `VerifyAsync` hashes the presented token before store lookup. `ResendAsync` creates a replacement hash with a 24-hour expiry and returns the raw token for the email link.

Invalid addresses become `RecoveryEmailException`; persistence and one-time consumption are transactional store responsibilities.
