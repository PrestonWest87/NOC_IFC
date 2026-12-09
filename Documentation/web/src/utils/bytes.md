# Module: `web/src/utils/bytes.ts`

## Exports

| Symbol | Input | Behavior |
|---|---|---|
| `formatBackupBytes(value)` | Byte count | Returns `B` below 1 KiB, otherwise one decimal in KB/MB/GB/TB (1024-based); `Unknown size` for negative or non-finite input. Used by Backup & restore and Retention policies. |
