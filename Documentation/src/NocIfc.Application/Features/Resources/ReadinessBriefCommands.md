# `NocIfc.Application/Features/Resources/ReadinessBriefCommands.cs`

**Source:** [`src/NocIfc.Application/Features/Resources/ReadinessBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/Resources/ReadinessBriefCommands.cs)

## Purpose

Generates the Resource Allocation readiness brief. It reads equipment, equipment types, techs, fiber sites, and the home base from [`IResourceStore`](../../Abstractions/Resources/IResourceStore.md), builds [`ResourceReadiness`](ResourceReadiness.md), and sends its facts to the configured LLM in one request (no map-reduce; the input is small). The system prompt requires these Markdown sections: Readiness Summary (BLUF), Readiness Scores, Fiber Site Status, Equipment, Field Technicians, Recommended Actions, and an AI-generated-content footer. It tells the model to quote the precomputed scores exactly and use only the named resources. The prompt explains the two scores: *Deployable* readiness pools movable equipment (100% when Ready) and every tech (off duty included; 100% when Available); *Site* readiness pools fiber sites (Good 100%, Degraded 50%, Down 0%) and permanent installs (100% when Ready or Deployed, 0% in maintenance or failed). There is no single overall score. The Readiness Scores section lists deployable, site, equipment, tech, fiber-site, and permanent-install scores with counts, and Fiber Site Status also calls out permanent installs that are not working. Temperature 0.3, at most 4,096 tokens, 300-second timeout.

## Behavior

- Progress stages: `gathering`, `synthesizing`, `complete`, or `error` (the shared `BriefGenerationProgress`).
- Fails without calling the LLM when AI is disabled or there is nothing to count (both the Deployable and Site totals are zero).
- A failed or empty completion returns an error and keeps the previous brief; only a successful brief is saved, with the current UTC time.
- `GetLatestAsync` returns the saved brief.

Started from [`ResourcesController`](../../../NocIfc.Api/Controllers/ResourcesController.md) through `DashboardBriefGenerationState`. There is no schedule and no email; generation is on demand.
