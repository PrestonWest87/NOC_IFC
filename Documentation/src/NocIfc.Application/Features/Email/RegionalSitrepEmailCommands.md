# `RegionalSitrepEmailCommands`

**Source:** [`src/NocIfc.Application/Features/Email/RegionalSitrepEmailCommands.cs`](../../../../../src/NocIfc.Application/Features/Email/RegionalSitrepEmailCommands.cs)

## Purpose

Builds and sends the two Regional Grid situation-report emails on the server from structured data, replacing the former generic endpoint that accepted caller-built HTML and attachments.

## Behavior

`SendExecutiveSitrepAsync` reads `total_sites`, `at_risk_sites`, `highest_risk`, `district_distribution` (`District`/`Count`), and `nws_distribution` (`NWS Alert`/`Count`) from the compile-map analytics object (at most 50,000 characters, 500 rows per distribution). It renders the Executive Grid Threat Report with HTML-encoded labels and safe Markdown for the briefing (≤ 20,000 characters) and analyst notes (≤ 10,000), and attaches a warning/watch bar chart (`weather-posture.svg`) and `weather-breakdown.csv`. Zero-count rows are dropped and rows are ordered by count; the chart omits the `None` alert row. CSV fields are quoted and prefixed with `'` when they start with a spreadsheet formula character.

`SendHazardSitrepAsync` renders an encoded table of at most 50 affected sites.

Both accept up to 20 unique recipients through `EmailAddressRules.ParseList`, require at least one, use fixed subjects, and send through `IEmailSender`. Bounds violations throw `ArgumentException` before anything is sent.
