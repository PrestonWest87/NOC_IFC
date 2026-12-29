# `NocIfc.Infrastructure/Integrations/Llm/SharedFileLlmRequestAdmissionGate.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Llm/SharedFileLlmRequestAdmissionGate.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Llm/SharedFileLlmRequestAdmissionGate.cs)

## Cross-process inference pacing

The singleton gate places `.llm-request.lock` beside the configured SQLite database. A process-local semaphore coordinates callers in one host; an exclusive `FileShare.None` handle coordinates separate API and Worker containers that mount the same data directory. No prompt, response, or request metadata is written to the lock file, and the OS releases the handle if a host exits.

After each completed or failed request, the gate records the completion time in the lock file's modification time and requires one idle second before admitting the next inference request. Cancellation while waiting releases any acquired resources. This serializes and paces app-originated inference calls; it is not a GPU-compute cap and does not coordinate unrelated clients that do not share the data directory.
