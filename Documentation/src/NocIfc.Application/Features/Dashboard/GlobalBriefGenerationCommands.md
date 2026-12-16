# `GlobalBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs)

## Purpose

Builds the US critical-infrastructure threat brief from current OSINT, CISA, cloud, weather, and perimeter data.

## Pipeline and output

The command loads the current `ExecutiveIntelQueries` assessment with 24-hour scored articles, KEVs, non-maintenance cloud outages (at most 30), and Arkansas hazards; filters CI/US/APT relevance; map/reduces cyber and physical evidence; then assembles sector/actor/CVE and local-posture sections. A deterministic Global CIS assessment block is authoritative; generated prose that claims a conflicting level is rejected. The brief includes source-grounded priority actions and a correlation disclaimer. Failed/incomplete map/reduce or save operations preserve the previous successful brief; progress is emitted to the caller.
