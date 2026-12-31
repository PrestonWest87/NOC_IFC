# `InfrastructureStabilityBriefCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/InfrastructureStabilityBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/InfrastructureStabilityBriefCommands.cs)

## Purpose

Generates the Infrastructure Stability Brief for the Global Dashboards Infrastructure tab with the configured LLM.

Inputs include stability samples, the Helix change calendar, Intrusive MOPs, and access-scoped AIOps RCA alerts, Fiber Incident Console incidents, NWS weather alerts, Operational Emails, and corroborating shift logs.

The command follows the Global Brief's background-generation flow. It maps correlating evidence within token limits, reduces summaries when they exceed the final context budget, and synthesizes the final brief. It reports stages, counts, and aggregate provider token usage.

Complete source stability facts bypass map/reduce and go directly to final synthesis for analysis. The report does not include them as data tables. The command keeps the model's Area Assessment only when it covers every area and contains no raw metric details. Otherwise, it supplies a concise, qualitative, source-based assessment that covers every area.

The command returns the brief to the requesting user. It holds the brief only in API/browser process memory and does not store it in the database.

## Contract

`GenerateAsync(nowUtc, scope, cancellationToken)` returns `InfrastructureStabilityBrief(Brief, Error, ModelFailed)` to direct callers. `GenerateForDashboardAsync(nowUtc, scope, reportProgress, cancellationToken, bypassResponseCache)` adapts the same generator to `BriefGenerationResult` and sends `BriefGenerationProgress` callbacks to the API background worker.

### Generation behavior

The command returns an error without calling the model when AI is disabled or when there are no usable inputs. Usable inputs are:

- samples from the last 30 Central days, read by [`InfrastructureStabilityCommands.GetAsync`](InfrastructureStabilityCommands.md);
- stored change requests, read by [`ChangeRequestCommands.GetAsync`](ChangeRequestCommands.md);
- MOPs in range, read by [`IntrusiveMopCommands.ListAsync`](IntrusiveMopCommands.md).

Complete source stability facts are placed in a separate untrusted block and sent directly to final synthesis. They do not pass through map/reduce.

Planned changes, MOPs, and access-scoped correlating evidence are split into heading-aware records. The command packs them in source order using discovered provider limits, configured context size, and a 32,000-token map/reduce soft cap. It uses the shared model-aware token counter.

Every correlating record is retained. A provider-limit failure does not silently drop a batch. The command recursively splits oversized batches that fail. It reduces map outputs in token-bounded rounds only when needed. If all source stability facts and reduced evidence do not fit the synthesis budget, generation fails rather than truncating evidence.

After a successful completion, the command checks whether Area Assessment covers every area and avoids raw metric dumps. It replaces an incomplete or data-dumping assessment with qualitative availability-band summaries.

Final synthesis uses temperature 0.2, the provider's maximum output within the model's available context and safety reserve, and a 300-second timeout. Manual Dashboard runs bypass the completion cache.

### Progress and usage

Progress stages are `gathering`, `preparing`, `map`, `reduce`, `synthesizing`, `complete`, and `error`.

The `llm_usage` snapshot aggregates provider/model, completion-call count, provider-reported prompt/completion/total tokens, optional reasoning and cached-prompt tokens, cache-bypass state, and last finish reason across map, reduce, retry, and final calls. Provider counts remain null when not reported. The command never includes reasoning text.

### Prompt rules and report content

The fixed system prompt requires Bottom Line, Area Assessment, Likely Contributors, Intrusive MOPs, Planned Changes, Trend, Recommended Actions, and an AI-generated-content footer.

Final synthesis receives the complete per-area source stability block for analysis. The user-facing report excludes raw measurement values and series. If Area Assessment is incomplete or contains raw data dumps, the command replaces it with qualitative source-based summaries.

The nullable `llm_infrastructure_stability_brief_enable_thinking` setting overrides the nullable shared `llm_enable_thinking` setting. A null value inherits the shared setting.

The prompt links a change to an area only when the change summary names that area. It links a change to a stability dip only when the change window overlaps the dip. The prompt labels these links as possible and prohibits inventing a window for a change that has none.

Likely Contributors uses time first, then place/type:

- Fiber incidents and Fiber Hut sites point to SWF.
- Substation, SCADA, and power sites point to G&T.
- Data center and compute sites point to Data Center.
- Routers, switches, and core sites point to Backbone.
- Severe weather can affect any area.
- Maintenance and outage emails use the times in their fields. Disruptive notices receive the most weight; fiber notices point to SWF.

"Likely" requires both a time and place/type match. "Possible" requires one. The brief cites its evidence. A flat reduction that lasts many hours is described as a persistent condition.

The command marks evidence withheld by `scope` as "not included" and does not speculate about it.

Shift logs are hidden corroboration. Mapped evidence may use `[HIDDEN_CORROBORATION]` internally, but a note alone cannot establish a contributor, incident, timing, or cause. Conflicting evidence does not remove a record. The brief never mentions, quotes, counts, or cites shift logs or analysts, and never says whether shift logs were provided.

A failed or incomplete map, reduce, or final completion returns a failure message and retains the latest usage snapshot. For model failures, direct callers receive `ModelFailed` set to true.

### Fact builders

`BuildFacts(metrics, samples, changes, changesImportedAtUtc, nowUtc)` is public for tests. It combines `BuildStabilityFacts` and `BuildChangeFacts`.

`BuildStabilityFacts` returns, per metric:

- 24-hour averages and the number of reporting devices;
- every hourly average across devices in that window;
- the lowest-availability devices, or `"none"`;
- daily averages.

Device details include node, interface, description, AIOps site or `"unmapped"`, 24-hour availability, lowest hour and time, and any populated response-time, packet-loss, and percent-down values. All times use Central time, and values are rounded to two decimals. The builder emits only populated nullable measurements. It omits absent columns rather than labeling them missing, but still lists areas with no data.

`BuildChangeFacts` adds the change calendar. It omits Cancelled changes but keeps Closed changes because completed work can explain a dip. The builder includes import time, current time, counts per risk band, and up to `MaxChangesInFacts` (100) changes, highest risk first. Each change includes its Central-time window, labeled upcoming, in progress, ended relative to `nowUtc`, or `"no window"`. The facts also report how many changes were left out. If no calendar was imported, they say so.

The stability window is the 24 hours ending at the newest sample. If only changes are stored, it ends at `nowUtc`.

`BuildMopFacts(mops, fromUtc, toUtc, nowUtc)` is public for tests. It includes MOPs dated on or after `MopLookbackDays` (7) days before the window's Central start date. It reports counts per level and up to `MaxMopsInFacts` (50) MOPs, High first and then by date. Each MOP includes work orders, summary, and description, cut at 200, 400, and 800 characters. Its Central date determines whether it is before the window, in the stability window, today, or upcoming.

The prompt's Intrusive MOPs section summarizes High and Medium MOPs that are in the window, today, or upcoming. It counts the rest. It links a MOP to a dip only as possible, and only when its date covers the dip and its text names the area.

`BuildContextFacts(context, scope, fromUtc, toUtc)` is public for tests. It includes the window in Central time and these records from [`IInfrastructureContextStore`](../../Abstractions/Reporting/IInfrastructureContextStore.md):

- alert groups, maintenance sites, Fiber Incident Console incidents, and weather alerts;
- Operational Emails with template name, ID, send time, subject, and visible composer fields by label. It omits contact, callback, Maps URL, network-order, and circuit fields;
- shift logs with time, period, author role, and content cut at `MaxShiftLogCharacters` (800). It omits log number and analyst name. The section is omitted if there are no logs or if `scope` withholds them.

Each record uses one line and Central time. The builder puts free text on one line and cuts it at 200 characters. Builders keep their domain caps. `BuildEvidenceItems` repeats each correlating-evidence heading as context for token-bounded map records. Stability metrics bypass those summaries and remain available to final synthesis.

## Consumers

`POST /dashboard/infrastructure-stability/brief` in [`DashboardController`](../../../NocIfc.Api/Controllers/DashboardController.md).
