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

`Build` also writes `Facts`, the plain-text input for the LLM. The facts include:

- the home base and scoring/site rules generated from `ResourceRules`;
- deployable and site scores;
- equipment, weighted technician, site, and permanent-install scores with status counts;
- movable `FAILED` totals, counted at 0, and `UNAVAILABLE` totals, which are excluded;
- ready, deployed, in-maintenance, and failed counts for each equipment type in Admin list order, including types with no movable items; unavailable counts; and the number of permanent installs that are ready.

For sites, the facts list each Down or Degraded site, with Down sites first. They include the status, whether an operator set it (with the operator and quoted comment) or equipment caused the degradation, and the on-site technicians and equipment. If there are none, the facts say `NO RESOURCES ASSIGNED`. They also list Good sites that still have movable resources.

The facts list every movable item that is not Ready, with its location and status description. They also list every permanent install that is not Ready, including deployed installs in use, with its site. Each technician appears with status and location.

Remote technicians and equipment they carry are labeled `Remote`. They are not attributed to the home base or a fiber site.
