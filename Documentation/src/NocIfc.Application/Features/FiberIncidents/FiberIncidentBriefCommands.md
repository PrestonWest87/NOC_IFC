# `FiberIncidentBriefCommands.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBriefCommands.cs)

The command generates one AI brief for an incident, using the Resource Allocation readiness brief as a model. It sends one LLM request with temperature 0.3, a task ceiling of at most 4,096 tokens, and a 300-second timeout. `BuildFacts` creates the facts from saved incident detail and marks them as untrusted source data.

The provider adapter clamps the task ceiling to discovered model limits. If model metadata is unavailable, it uses 245,760 input and 16,384 output tokens. The adapter stitches output-limit continuations before reporting success.

C# computes aggregate affected/restored length and counts. Facts include at most 20 route ranges with span/restoration counts per range, circuits, counted groups/leads/milestones, and the newest 60 timeline entries. Times use US Central. The brief does not receive a row for every source span or splice point. The model does not calculate lengths or invent route details.

A successful close starts brief generation in the background after the factual close-out is committed. Manual generation or regeneration requires `reports.generate`. The command does not call the model when AI is inactive or the incident does not exist. A failed or incomplete response keeps the previous brief.

The command removes emoji from generated and retrieved brief content. It cleans legacy saved text on read without rewriting the incident row. `DashboardBriefGenerationState` runs the work in the background; [`IFiberIncidentBriefStore`](../../Abstractions/FiberIncidents/IFiberIncidentBriefStore.md) saves the result.
