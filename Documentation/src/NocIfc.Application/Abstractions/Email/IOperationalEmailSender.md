# `IOperationalEmailSender`

**Source:** [`src/NocIfc.Application/Abstractions/Email/IOperationalEmailSender.cs`](../../../../../src/NocIfc.Application/Abstractions/Email/IOperationalEmailSender.cs)

## Purpose

Transport port for formatted operational messages with explicit To/Cc/Bcc envelopes.

## Contract

`OperationalEmailEnvelope` keeps BCC recipients separate from visible recipients and includes text/HTML alternatives plus attachment bytes. `SendOperationalEmailAsync` returns a success/error result; implementations must use BCC only in the SMTP envelope and not expose it in headers/body.
