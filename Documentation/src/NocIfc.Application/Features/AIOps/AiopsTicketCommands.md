# `AiopsTicketCommands`

**Source:** [`src/NocIfc.Application/Features/AIOps/AiopsTicketCommands.cs`](../../../../../src/NocIfc.Application/Features/AIOps/AiopsTicketCommands.cs)

## Purpose

Sends a manually composed plain-text RCA ticket after validating site and alert scope.

## Side-effect order

Non-administrators must have the target site in their allowed locations, and every supplied alert ID must be in scope before email is sent. The recipient defaults to the built-in Remedyforce/NOC pair only when no override is supplied. Alerts are marked dispatched only after successful delivery; a failed send leaves workflow state unchanged.
