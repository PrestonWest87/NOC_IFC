# `NocIfc.Api/Contracts/ExecutiveWeatherBriefRequest.cs`

**Source:** [`src/NocIfc.Api/Contracts/ExecutiveWeatherBriefRequest.cs`](../../../../src/NocIfc.Api/Contracts/ExecutiveWeatherBriefRequest.cs)

## Request contract

`ExecutiveWeatherBriefRequest` accepts `analytics` as raw optional `JsonElement` and integer `p1_at_risk`. The controller passes both to `ExecutiveWeatherBriefCommands`; this type performs no shape/range validation. The feature command parses/normalizes the analytics payload and bounds it before building the prompt. The route requires Regional Grid Executive Dash tab plus Generate Reports action.
