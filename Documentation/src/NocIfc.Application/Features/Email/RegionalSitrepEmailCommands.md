# `RegionalSitrepEmailCommands`

**Source:** [`src/NocIfc.Application/Features/Email/RegionalSitrepEmailCommands.cs`](../../../../../src/NocIfc.Application/Features/Email/RegionalSitrepEmailCommands.cs)

## Purpose

Builds and sends Regional Grid situation-report emails on the server from structured data, replacing the former generic endpoint that accepted caller-built HTML and attachments.

## Behavior

`SendExecutiveSitrepAsync` reads `total_sites`, `at_risk_sites`, `highest_risk`, `district_distribution` (`District`/`Count`), and `nws_distribution` (`NWS Alert`/`Count`) from the compile-map analytics object (at most 50,000 characters, 500 rows per distribution). It renders the Executive Grid Threat Report with HTML-encoded labels and safe Markdown for the briefing (≤ 20,000 characters) and analyst notes (≤ 10,000), and attaches a warning/watch bar chart (`weather-posture.svg`) and `weather-breakdown.csv`. Zero-count rows are dropped and rows are ordered by count; the chart omits the `None` alert row. CSV fields are quoted and prefixed with `'` when they start with a spreadsheet formula character.

`SendHazardSitrepAsync` renders an encoded table of at most 50 affected sites.

`SendForecastDaySitrepAsync` validates the date and bounded all-site and selected site-type priority/condition/SPC metrics with [`ForecastDayReportData`](../Regional/ForecastDayReportData.md), then builds a selected-day HTML email containing table bar charts for all-site forecast coverage, precipitation, condition mentions, and available SPC categories, probabilities, and significant areas. When supplied, up to 20 selected site types add separate aggregate coverage, precipitation, condition-mention, and SPC charts. It includes a supplied AI brief and analyst notes as safe Markdown. Days 1–2 explain the 10%-within-25-miles significant-event hatch threshold and the EF2+/2-inch/74-mph event definitions; Day 3 is labeled as the combined significant-probability/conditional-intensity product. Temperature ranges and caller-supplied HTML are not included.

All three send paths accept up to 20 unique recipients through `EmailAddressRules.ParseList`, require at least one, use fixed subjects, and send through `IEmailSender`. Bounds violations throw `ArgumentException` before anything is sent.
