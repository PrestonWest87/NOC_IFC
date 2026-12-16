# `FiberIncidentBriefCommands.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBriefCommands.cs)

Per-incident AI brief, modeled on the Resource Allocation readiness brief: one LLM request (temperature 0.3, at most 4,096 tokens, 300-second timeout) over facts built by `BuildFacts` from the saved incident detail. The facts carry every figure the brief may quote (affected and restored length in miles and kilometers, each span's state, circuits, crew milestones, and the newest 60 timeline entries, all in US Central time), so the model never does arithmetic. It fails without calling the model when AI is inactive or the incident does not exist; a failed or empty response keeps the previous brief. Runs in the background through `DashboardBriefGenerationState` and saves through [`IFiberIncidentBriefStore`](../../Abstractions/FiberIncidents/IFiberIncidentBriefStore.md).
