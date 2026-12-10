# `NocIfc.Api/Contracts/UserDirectoryResponse.cs`

**Source:** [`src/NocIfc.Api/Contracts/UserDirectoryResponse.cs`](../../../../src/NocIfc.Api/Contracts/UserDirectoryResponse.cs)

## Directory DTO

`UserDirectoryResponse.From(UserDirectoryEntry)` maps the authorized Users & Roles view: ID, username, profile/email/recovery status and pending email, account type, `roles` (all assigned role names), active state, created/sign-in/activity timestamps, and pending invitation flag. It excludes credentials/session tokens and capability hashes. Timestamps are passed through as `DateTime?`; UI formats them for America/Chicago. The endpoint requires the Users & Roles tab and `identity.users.manage`.
