# `ExecutiveWeatherBriefCommands`

**Source:** [`src/NocIfc.Application/Features/Regional/ExecutiveWeatherBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/Regional/ExecutiveWeatherBriefCommands.cs)

## Purpose

Produces a two-paragraph executive weather briefing from bounded regional analytics using the active LLM provider.

## Inputs and validation

`p1AtRisk` is limited to 0–100,000. Analytics must be null/object and no more than 50,000 characters; counts must be integers in range, labels at most 100 characters without line breaks, and district distribution a bounded array/object. Disabled LLM configuration returns a user-facing disabled message.

## Provider call and fallback

Provider/key/model come from saved AI settings. Context window determines a bounded token ceiling; the prompt treats analytics as untrusted data and requests two paragraphs at temperature 0.2 with a five-minute timeout. Failed/empty completion returns a `[WARN]` result instead of saving report content.
