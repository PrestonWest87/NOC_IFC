# `RecoveryReviewerQueries`

**Source:** [`src/NocIfc.Application/Features/Identity/RecoveryReviewerQueries.cs`](../../../../../src/NocIfc.Application/Features/Identity/RecoveryReviewerQueries.cs)

## Purpose

Finds users eligible to review or receive recovery workflow notifications.

## Behavior

`GetEmailAddressesAsync` requires an active account with a verified email, excludes the subject user when requested, and accepts administrators or roles containing the required action, Users & Roles tab, and Settings & Admin page. Duplicate email addresses are returned once in stable directory order.
