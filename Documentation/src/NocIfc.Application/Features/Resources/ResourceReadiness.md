# `NocIfc.Application/Features/Resources/ResourceReadiness.cs`

**Source:** [`src/NocIfc.Application/Features/Resources/ResourceReadiness.cs`](../../../../../src/NocIfc.Application/Features/Resources/ResourceReadiness.cs)

## Purpose

The only place Resource Allocation readiness is computed: the Allocation board shows it through `GET /resources/readiness` ([Resource Allocation page](../../../../web/src/pages/ResourcesPage.md)) and the readiness brief sends its facts to the model. Every status is scored by [`ResourceRules`](../../../NocIfc.Domain/Resources/ResourceEntries.md#resourcerules):

- Equipment: movable items with a score in `MovableScores` (so `UNAVAILABLE` is not counted).
- Personnel: every tech, including Remote and off-duty techs, by `PersonnelScores`; a Remote location does not reduce or remove an AVAILABLE tech's score.
- Fiber sites: each site's `Status` (the more severe of the operator's status and its equipment's), by `SiteScores`.
- Installed: every permanent install, by `InstallScores`.
- `Deployable` pools equipment and weighted personnel; `Site` pools fiber sites and installed. Each is total points ÷ total items; there is no combined score. `ReadinessScore.Percent` rounds half away from zero and is null when nothing is counted.

## Facts

`Build` also writes `Facts`, the plain-text input for the LLM. It lists the home base; the scoring and site rules, generated from `ResourceRules`; deployable and site scores; equipment, weighted tech, site, and permanent-install scores with status counts; movable `FAILED` totals (counted at 0) and `UNAVAILABLE` totals (excluded); ready, deployed, in-maintenance, and failed counts for each equipment type in admin list order (including types with no movable items), with unavailable counts and how many permanent installs are ready; each down or degraded site (down first) with its status, whether an operator set it (with who and the quoted comment) or its equipment degrades it, and onsite techs and equipment, or `NO RESOURCES ASSIGNED`; good sites that still hold movable resources; every movable item that is not ready with location and status description; every permanent install that is not ready (including deployed installs in use), with its site; and every tech with status and location. Remote techs and equipment they carry are labeled `Remote` and are not attributed to the home base or a fiber site.
