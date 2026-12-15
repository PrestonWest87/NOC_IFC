# `ShiftLogEntry`

**Source:** [`src/NocIfc.Domain/Logbook/ShiftLogEntry.cs`](../../../../src/NocIfc.Domain/Logbook/ShiftLogEntry.cs)

## Purpose

Represents one shift-log entry returned by the logbook store and application commands.

## Contract

The record carries ID, analyst/author role, shift date/period, content, creation time, and soft-delete state. Ownership and manager rules are enforced by the application/store; this data type does not itself authorize deletion or restoration.
