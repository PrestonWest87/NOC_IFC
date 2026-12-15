# `NocIfc.Application/Features/Resources/ResourceReadiness.cs`

**Source:** [`src/NocIfc.Application/Features/Resources/ResourceReadiness.cs`](../../../../../src/NocIfc.Application/Features/Resources/ResourceReadiness.cs)

## Purpose

Computes Resource Allocation readiness on the server, for the readiness brief. The scoring matches the Allocation board's `readiness()` ([Resource Allocation page](../../../../web/src/pages/ResourcesPage.md)):

- Equipment: movable items except `UNAVAILABLE` (`UncountedStatuses`); `READY` scores 1, while `DEPLOYED`, `MAINTENANCE`, and `FAILED` score 0.
- Personnel: every tech, off duty included; `AVAILABLE` scores 1, `EN_ROUTE` 0.5, and `COMMITTED`/`OFF_DUTY` 0.
- Fiber sites use one status: a manually saved value wins until a health-relevant equipment or carried-equipment location change recomputes it. Otherwise onsite `FAILED` equipment or a `DEPLOYED` permanent install makes the status `DEGRADED`; `GOOD` scores 1, `DEGRADED` 0.5, and `DOWN` 0. A movable deployed item alone does not degrade its site.
- Installed: every permanent install; `READY` scores 1, while `DEPLOYED` (in use), `MAINTENANCE`, and `FAILED` score 0.
- `Deployable` pools equipment and weighted personnel; `Site` pools fiber sites and installed. Each is total points ÷ total items; there is no combined score. `ReadinessScore.Percent` rounds half away from zero and is null when nothing is counted.

## Facts

`Build` also writes `Facts`, the plain-text input for the LLM. It lists the home base; deployable and site scores; equipment, weighted tech, site, and permanent-install scores with status counts; movable `FAILED` totals (counted at 0) and `UNAVAILABLE` totals (excluded); ready, deployed, in-maintenance, and failed counts for each equipment type in admin list order (including types with no movable items), with unavailable counts and how many permanent installs are ready; each down or degraded site (down first) with its current status and onsite techs and equipment, or `NO RESOURCES ASSIGNED`; good sites that still hold movable resources; every movable item that is not ready with location and status description; every permanent install that is not ready (including deployed installs in use), with its site; and every tech with status and location. Equipment a tech carries counts at the tech's site.
