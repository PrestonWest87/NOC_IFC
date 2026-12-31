# `NocIfc.Application/Features/Resources/ReadinessBriefCommands.cs`

**Source:** [`src/NocIfc.Application/Features/Resources/ReadinessBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/Resources/ReadinessBriefCommands.cs)

## Purpose

The command reads equipment, equipment types, technicians, fiber sites, and the home base from [`IResourceStore`](../../Abstractions/Resources/IResourceStore.md). It builds [`ResourceReadiness`](ResourceReadiness.md) facts and sends them to the configured LLM in one request. The input is small, so the command does not use map/reduce. It marks the facts as untrusted data.

The prompt requires these Markdown sections: Readiness Summary (BLUF), Readiness Scores, Fiber Site Status, Equipment, Field Technicians, Recommended Actions, and an AI-generated-content footer. It tells the model to quote precomputed scores exactly and use only the named resources.

The facts include the scoring rules generated from `ResourceRules`; the prompt does not restate them. The prompt says there is no single overall score. It also says that a quoted operator comment explains why a site was set manually. Readiness Scores lists deployable, site, equipment, technician, fiber-site, and permanent-install scores with counts. Fiber Site Status also calls out permanent installs that are not working.

The request uses temperature 0.3 and a 300-second timeout. It requests the provider's maximum output within the remaining context. If limits are unavailable, it uses 245,760 input and 16,384 output tokens. The saved Resource Readiness reasoning override applies; null inherits the shared mode. The provider adapter stitches output-limit continuations.

## Behavior

- Progress stages: `gathering`, `synthesizing`, `complete`, or `error` (the shared `BriefGenerationProgress`).
- Fails without calling the LLM when AI is disabled or there is nothing to count (both the Deployable and Site totals are zero).
- A failed or empty completion returns an error and keeps the previous brief; only a successful brief is emoji-stripped and saved, with the current UTC time.
- `GetLatestAsync` returns the saved brief with legacy content emoji-stripped on read, without rewriting the persisted value.

Started from [`ResourcesController`](../../../NocIfc.Api/Controllers/ResourcesController.md) through `DashboardBriefGenerationState`. There is no schedule and no email; generation is on demand.
