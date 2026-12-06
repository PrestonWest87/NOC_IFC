# `NocIfc.Api/Services/CustomReportGenerationState.cs`

**Source:** [`src/NocIfc.Api/Services/CustomReportGenerationState.cs`](../../../../src/NocIfc.Api/Services/CustomReportGenerationState.cs)

## Custom report background state

`Start(input)` creates a GUID and process-local state, acquires the restore writer gate, and launches `CustomReportCommands.GenerateAsync` in a fresh async DI scope. If restore is active, it returns an ID with completed error state rather than beginning work. Progress updates are atomically applied with `ConcurrentDictionary.AddOrUpdate`.

`GetProgress` reads progress without consuming the result. `TryTakeResult` succeeds only when a final result exists, removes the entire generation entry, and returns that result once. This allows clients to poll progress and then consume a completed report exactly once.

Thrown exceptions are logged with generation ID and converted to generic error progress/result. The restore gate is released in `finally`. Progress/results are in-memory only. Each `Start` removes finished results from generations started more than an hour earlier (a closed tab never fetches them); API restart loses active generation state. Controllers separately enforce Report Builder/Generate Reports permissions and request bounds.
