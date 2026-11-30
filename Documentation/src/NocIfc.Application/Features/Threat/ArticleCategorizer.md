# `ArticleCategorizer`

**Source:** [`src/NocIfc.Application/Features/Threat/ArticleCategorizer.cs`](../../../../../src/NocIfc.Application/Features/Threat/ArticleCategorizer.cs)

## Purpose

Assigns one deterministic category to article text using compiled case-insensitive regular-expression rules.

## Algorithm

The nine rule groups cover cyber exploits, malware/threats, ICS/OT/SCADA, cloud/IT infrastructure, physical security/crime, severe weather/natural hazards, geopolitics/policy, AI/emerging technology, and data breach/privacy. The category with the greatest number of regex matches wins; ties retain the earlier rule order. Empty text and zero matches return `General`.
