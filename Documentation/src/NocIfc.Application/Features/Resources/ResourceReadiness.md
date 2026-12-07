# `NocIfc.Application/Features/Resources/ResourceReadiness.cs`

**Source:** [`src/NocIfc.Application/Features/Resources/ResourceReadiness.cs`](../../../../../src/NocIfc.Application/Features/Resources/ResourceReadiness.cs)

## Purpose

Computes Resource Allocation readiness on the server, for the readiness brief. The scoring matches the Allocation board's `readiness()` ([Resource Allocation page](../../../../web/src/pages/ResourcesPage.md)):

- Equipment: movable items except `FAILED` and `UNAVAILABLE` (`UncountedStatuses`); `READY` scores 1.
- Personnel: every tech, off duty included; `AVAILABLE` scores 1, `EN_ROUTE` 0.5, and `COMMITTED`/`OFF_DUTY` 0.
- Fiber sites: `GOOD` 1, `DEGRADED` 0.5, `DOWN` 0.
- Installed: every permanent install; `READY` or `DEPLOYED` scores 1 (`InstallWorking`), `MAINTENANCE` and `FAILED` 0.
- `Deployable` pools equipment and weighted personnel; `Site` pools fiber sites and installed. Each is total points ÷ total items; there is no combined score. `ReadinessScore.Percent` rounds half away from zero and is null when nothing is counted.

## Facts

`Build` also writes `Facts`, the plain-text input for the LLM. It lists the home base; the deployable and site scores; the equipment, weighted tech, fiber site, and permanent install scores with status counts; movable `FAILED` and `UNAVAILABLE` totals (not counted); ready, deployed, and in-maintenance counts for every equipment type by label in admin list order (types with no movable items say so), with that type's failed and unavailable items and how many of its permanent installs are working; each down or degraded site (down first) with the techs and equipment at it, or `NO RESOURCES ASSIGNED`; good sites that still hold resources; every movable item that is not ready (`FAILED` and `UNAVAILABLE` included), with location and status description; every permanent install that is not working, with its site; and every tech with status and location. Equipment a tech carries counts at the tech's site.
