# `GlobalBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs)

## Purpose

Builds an evidence-focused Global Threat Brief from current OSINT, CISA, cloud, regional hazard, and perimeter-crime data.

## Pipeline and output

The command loads up to 500 RSS/OSINT articles from the preceding 24 hours without an application score/status filter, up to 300 stored KEVs, up to 30 non-maintenance cloud-status rows updated in the preceding day, and up to 100 active/effective/unexpired hazard rows before filtering them to Arkansas/border coverage. It also loads up to 50 crime records returned for the preceding 24 hours within 10 stored miles. Article, KEV, cloud, weather, and crime payloads retain source fields while excluding application score labels and derived geography. Context-window-bounded map and reduction stages feed a fixed-section narrative prompt that prohibits outside knowledge, unsupported inference, and generated recommendations. Empty input produces a scope-limited no-data report; a generated report must contain every required section before save. Failed map/reduction/synthesis or save operations preserve the previous successful brief. Progress is emitted to the caller.
