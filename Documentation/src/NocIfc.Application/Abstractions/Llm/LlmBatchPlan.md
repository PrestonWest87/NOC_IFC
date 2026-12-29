# `LlmBatchPlan`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/LlmBatchPlan.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/LlmBatchPlan.cs)

## Contract

`PlannableUnit<T>` carries a stable unit ID, payload, rendered evidence text, token estimate, salience score, and domain tag. `LlmBatchPlan<T>` returns the deterministically ordered units, complete batch membership, input cap, base prompt estimate, and total unit estimate, together with whether a single pass fits.

`LlmUnitTooLargeException` identifies an indivisible evidence unit whose estimated size exceeds the capacity remaining after system/wrapper overhead. Callers must fail or apply an explicit source-level compression policy; the planner does not silently truncate the unit.
