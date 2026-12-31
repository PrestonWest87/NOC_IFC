# `NocIfc.Api/Contracts/BackupRestoreContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/BackupRestoreContracts.cs`](../../../../src/NocIfc.Api/Contracts/BackupRestoreContracts.cs)

## Backup DTOs

- `BackupStatusResponse`: encryption readiness, byte maximum, scheduled retention policy.
- `BackupEntryResponse`: ID/filename/kind/time/size plus nullable table count, legacy-model presence, reason, and encrypted size; optional properties are omitted when absent.
- `StagedBackupEntryResponse`: stage ID/time/size, validation metadata when available, and `preparation_state` (always present) with optional `preparation_message`, `preparation_percent`, and `preparation_error` from the `restore-preparer`.
- `BackupRestoreResultResponse`: restore status/source time/table count, whether any model was restored, credential-invalidation counts, safety-backup filename, and staged-package cleanup count.

Each mapper copies safe domain metadata. Encryption keys, decrypted file contents, and per-table row data are never represented here. The restore result's legacy `model_restored` field stays in the contract for compatibility even though current C# restore ignores legacy model payloads. See [backup API](../../../reference/API.md).
