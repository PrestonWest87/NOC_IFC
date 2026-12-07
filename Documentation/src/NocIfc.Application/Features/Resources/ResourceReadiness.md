# `NocIfc.Application/Features/Resources/ResourceReadiness.cs`

**Source:** [`src/NocIfc.Application/Features/Resources/ResourceReadiness.cs`](../../../../../src/NocIfc.Application/Features/Resources/ResourceReadiness.cs)

## Purpose

Computes Resource Allocation readiness on the server, for the readiness brief. The scoring matches the Allocation board's `readiness()` ([Resource Allocation page](../../../../web/src/pages/ResourcesPage.md)):

- Equipment: movable items only (permanent installs are left out); `READY` scores 1.
- Personnel: every tech, off duty included; `AVAILABLE` scores 1.
- Fiber sites: `GOOD` 1, `DEGRADED` 0.5, `DOWN` 0.
- Overall pools every item: total points ÷ total items. `ReadinessScore.Percent` rounds half away from zero and is null when nothing is counted.

## Facts

`Build` also writes `Facts`, the plain-text input for the LLM. It lists the home base; the four scores with status counts; ready, deployed, and in-maintenance counts for every equipment type by label in admin list order (types with no movable items say so; permanently installed, `FAILED`, and `UNAVAILABLE` items are counted per type but left out of the score); a separate line with the permanent, `FAILED`, and `UNAVAILABLE` totals; each down or degraded site (down first) with the techs and equipment at it, or `NO RESOURCES ASSIGNED`; good sites that still hold resources; every movable item that is not ready (`FAILED` and `UNAVAILABLE` included), with location and status description; and every tech with status and location. Equipment a tech carries counts at the tech's site.
