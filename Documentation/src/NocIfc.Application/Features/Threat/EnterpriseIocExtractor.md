# `EnterpriseIocExtractor`

**Source:** [`src/NocIfc.Application/Features/Threat/EnterpriseIocExtractor.cs`](../../../../../src/NocIfc.Application/Features/Threat/EnterpriseIocExtractor.cs)

## Purpose

Refangs article text and extracts network, host-artifact, actor-infrastructure, cloud/DevOps, and taxonomy indicators.

## Validation and output

The extractor deduplicates normalized values, rejects special/private/multicast IP ranges (including IPv4-mapped IPv6), ignores common benign domains/IPs, normalizes hash/CVE/MITRE casing, and attaches a 45-character context window, normalized to plain text by [`IocContextText`](IocContextText.md) (tags and entities removed). Rule patterns are declared in one ordered list; newly added rules should include a category/type and corresponding extraction tests.
