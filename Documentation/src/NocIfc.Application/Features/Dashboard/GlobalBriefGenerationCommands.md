# `GlobalBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs)

## Purpose

Builds the US critical-infrastructure threat brief from current OSINT, CISA, cloud, weather, and perimeter data.

## Pipeline and output

The command loads 24-hour scored articles, KEVs, cloud outages (planned-maintenance notices excluded, at most 30), and Arkansas hazards, filters CI/US/APT relevance, map/reduces cyber and physical evidence, then assembles sector/actor/CVE and local-posture sections. The brief includes a threat level, source-grounded priority actions, and a correlation disclaimer. Failed map/reduce or save operations return failure and preserve the previous successful brief; progress is emitted to the caller.
