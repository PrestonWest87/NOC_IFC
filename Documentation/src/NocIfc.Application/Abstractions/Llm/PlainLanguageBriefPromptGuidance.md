# `PlainLanguageBriefPromptGuidance`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/PlainLanguageBriefPromptGuidance.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/PlainLanguageBriefPromptGuidance.cs)

Adds a shared plain-language instruction block to supported model prompts. It asks the model to write for the stated audience, lead with the key message, use direct language, explain necessary terms, preserve required structure and material facts, and distinguish evidence from analysis and uncertainty.

This helper changes the prompt string only. It does not validate provider output or guarantee that a model follows the instructions. Operators must review generated text. See the [LLM Pipeline](../../../../architecture/LLM_PIPELINE.md) and [Documentation Standard](../../../../engineering/DOCUMENTATION_STANDARD.md).
