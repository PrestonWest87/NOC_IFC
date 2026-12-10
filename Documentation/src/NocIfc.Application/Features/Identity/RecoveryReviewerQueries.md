# `RecoveryReviewerQueries`

**Source:** [`src/NocIfc.Application/Features/Identity/RecoveryReviewerQueries.cs`](../../../../../src/NocIfc.Application/Features/Identity/RecoveryReviewerQueries.cs)

## Purpose

Finds users eligible to review or receive recovery workflow notifications.

## Behavior

`GetEmailAddressesAsync` requires an active account with a verified email, excludes the subject user when requested, and accepts users whose roles (union) hold `system.admin`, or the requested review ability plus `page.admin` and `tab.admin.users`.
