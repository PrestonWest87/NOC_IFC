# `AiopsSitrepActionCommands`

**Source:** [`src/NocIfc.Application/Features/AIOps/AiopsSitrepActionCommands.cs`](../../../../../src/NocIfc.Application/Features/AIOps/AiopsSitrepActionCommands.cs)

## Purpose

Implements the three Dashboard SITREP actions: rolling-summary refresh, scoring rationale, and KEV security audit.

## Authorization and data flow

`RequiredPermission` maps each action name to its grant; scoring rationale and security audit additionally require all site types. Rolling refresh reads the prior 24 hours of bounded article/hazard/cloud inputs and saves only successful output. Scoring rationale caps article/crime/KEV inputs and map/reduces article batches. Security audit loads up to 50 recent KEVs, compares them with configured tech-stack text, and synthesizes only non-CLEAR matches.

LLM provider, API key, model, context window, token ceiling, and five-minute timeout come from the selected stored AI profile. Disabled/empty/failing LLM calls return error/warning results without saving a failed rolling summary.
