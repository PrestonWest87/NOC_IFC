# `GenerateArticleBlufCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/GenerateArticleBlufCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/GenerateArticleBlufCommands.cs)

## Purpose

Generates a four-point article BLUF and persists it only after successful LLM completion.

## Flow

The command validates article ID/existence and enabled AI, sends full text up to 3,000 characters when useful or summary up to 1,500 otherwise inside an untrusted `ARTICLE` boundary, and requests exact Core Event/Impact Radius/Technical Details/Actionable Posture bullets. It uses the selected provider and a context-bounded token limit with a five-minute timeout; discovered model limits cap the request, falling back to 245,760 input/16,384 output tokens when unavailable. The shared adapter stitches output-limit continuations. Empty, warning, or incomplete output is not saved; persistence failure returns article-not-found.
