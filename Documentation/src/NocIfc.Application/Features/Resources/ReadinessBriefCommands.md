# `NocIfc.Application/Features/Resources/ReadinessBriefCommands.cs`

**Source:** [`src/NocIfc.Application/Features/Resources/ReadinessBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/Resources/ReadinessBriefCommands.cs)

## Purpose

Generates the Resource Allocation readiness brief. It reads equipment, equipment types, techs, fiber sites, and the home base from [`IResourceStore`](../../Abstractions/Resources/IResourceStore.md), builds [`ResourceReadiness`](ResourceReadiness.md), and sends its facts to the configured LLM in one request (no map-reduce; the input is small). Facts are marked as untrusted data. The system prompt requires these Markdown sections: Readiness Summary (BLUF), Readiness Scores, Fiber Site Status, Equipment, Field Technicians, Recommended Actions, and an AI-generated-content footer. It tells the model to quote the precomputed scores exactly and use only the named resources. The prompt does not restate the scoring: the facts begin with the rules, generated from `ResourceRules`, and the prompt says there is no single overall score and that a quoted operator comment is the reason a site was set by hand. The Readiness Scores section lists deployable, site, equipment, tech, fiber-site, and permanent-install scores with counts, and Fiber Site Status also calls out permanent installs that are not working. Temperature 0.3 and a 300-second timeout; the request uses the provider maximum output (245,760 input/16,384 output fallback when limits are unavailable), bounded by remaining context. The saved Resource Readiness reasoning override (null inherits the shared mode) is applied to the call, and the provider adapter stitches output-limit continuations.

## Behavior

- Progress stages: `gathering`, `synthesizing`, `complete`, or `error` (the shared `BriefGenerationProgress`).
- Fails without calling the LLM when AI is disabled or there is nothing to count (both the Deployable and Site totals are zero).
- A failed or empty completion returns an error and keeps the previous brief; only a successful brief is emoji-stripped and saved, with the current UTC time.
- `GetLatestAsync` returns the saved brief with legacy content emoji-stripped on read, without rewriting the persisted value.

Started from [`ResourcesController`](../../../NocIfc.Api/Controllers/ResourcesController.md) through `DashboardBriefGenerationState`. There is no schedule and no email; generation is on demand.
