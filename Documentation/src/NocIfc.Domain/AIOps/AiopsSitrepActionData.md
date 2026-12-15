# `AiopsSitrepActionData`

**Source:** [`src/NocIfc.Domain/AIOps/AiopsSitrepActionData.cs`](../../../../src/NocIfc.Domain/AIOps/AiopsSitrepActionData.cs)

## Purpose

Defines the compact hazard/outage inputs used to build the rolling AIOps shift summary.

## Contract

`AiopsRollingBriefHazard` carries severity/title/location/description; `AiopsRollingBriefCloudOutage` carries provider/service/title. `AiopsRollingBriefInputs` combines those lists with article titles only, keeping this prompt input smaller than full dashboard records.
