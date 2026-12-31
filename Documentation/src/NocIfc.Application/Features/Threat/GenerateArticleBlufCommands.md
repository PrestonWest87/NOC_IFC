# `GenerateArticleBlufCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/GenerateArticleBlufCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/GenerateArticleBlufCommands.cs)

## Purpose

Generates a four-point article BLUF and persists it only after successful LLM completion.

## Flow

The command validates the article ID, confirms the article exists, and checks that AI is enabled. It sends full text up to 3,000 characters when useful. Otherwise, it sends a summary up to 1,500 characters. It wraps the text in an untrusted `ARTICLE` boundary.

The prompt requests four exact bullets: Core Event, Impact Radius, Technical Details, and Actionable Posture. The command uses the selected provider, a context-bounded token limit, and a five-minute timeout. Discovered model limits cap the request. If limits are unavailable, it uses 245,760 input and 16,384 output tokens. The shared adapter stitches output-limit continuations.

The command does not save empty, warning, or incomplete output. A persistence failure returns article-not-found.
