# `IAiopsSitrepActionStore`

**Source:** [`src/NocIfc.Application/Abstractions/AIOps/IAiopsSitrepActionStore.cs`](../../../../../src/NocIfc.Application/Abstractions/AIOps/IAiopsSitrepActionStore.cs)

## Purpose

Loads bounded inputs and persists the rolling shift summary used by the SITREP action and scheduled job.

## Contract

`GetRollingBriefInputsAsync` receives a UTC lookback interval and current time. `SaveRollingSummaryAsync` stores only the successfully generated summary and save time; generation/failure policy remains in `AiopsSitrepActionCommands`.
