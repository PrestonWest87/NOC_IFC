# `NocIfc.Api/Contracts/RestoreStatusContract.cs`

**Source:** [`src/NocIfc.Api/Contracts/RestoreStatusContract.cs`](../../../../src/NocIfc.Api/Contracts/RestoreStatusContract.cs)

## Progress response

`RestoreStatusResponse.From` maps restore ID, state, bounded message, optional percentage, start/update timestamps, and optional final `BackupRestoreResultResponse`. Date values are emitted as invariant UTC ISO strings with microseconds and literal `Z`; absent percent/result are omitted. The DTO contains no staged file bytes or encryption material. `RestoreStatusController` exposes it through the temporary public restore-ID polling path.
