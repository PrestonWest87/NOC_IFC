# `NocIfc.Api/Contracts/RcaSitrepActionRequest.cs`

**Source:** [`src/NocIfc.Api/Contracts/RcaSitrepActionRequest.cs`](../../../../src/NocIfc.Api/Contracts/RcaSitrepActionRequest.cs)

## SITREP action input

`RcaSitrepActionRequest` contains an `action` string and optional free-form `intel` object. `ToIntelInput()` maps raw cyber/physical article arrays and recent crimes into typed rationale inputs; text values are preserved, booleans become `True`/`False`, and other JSON values are compact-serialized. Missing/wrong-shaped arrays become empty lists.

This is a compatibility request envelope, not an authorization token: `AiopsRcaReadController` maps the action name to a required grant and separately requires all-site access for rationale/security audit. See [RCA SITREP API](../../../reference/API.md).
