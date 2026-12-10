# `InternalRiskData`

**Source:** [`src/NocIfc.Domain/Dashboard/InternalRiskData.cs`](../../../../src/NocIfc.Domain/Dashboard/InternalRiskData.cs)

## Purpose

Represents persisted internal-risk snapshots, history points, and the hardware/software inventory projection used by risk and brief generation.

## Contract

Snapshot JSON blobs are exposed as `JsonElement` values to preserve the existing payload shape. The snapshot also carries its `CisRiskAssessment` and bounded scoring details. Hardware entries include IP/name/OS product/vendor/version fields; software entries expose a name. Inventory groups both lists; risk scoring and asset correlation are implemented by application services.
