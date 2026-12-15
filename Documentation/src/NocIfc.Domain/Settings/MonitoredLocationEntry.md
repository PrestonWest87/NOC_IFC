# `MonitoredLocationEntry`

**Source:** [`src/NocIfc.Domain/Settings/MonitoredLocationEntry.cs`](../../../../src/NocIfc.Domain/Settings/MonitoredLocationEntry.cs)

## Purpose

Represents a monitored site and the operational metadata consumed by Facilities, AIOps, regional mapping, and escalation.

## Contract

The record carries ID/name/coordinates, location type/district/priority, current SPC risk and update time, maintenance state/ETR/reason, automatic/escalation ticket and dispatch timestamps, and status-change actor/time. The two contact records separate stored site-contact rows (`MonitoredLocationContactEntry`, with ID and sort order) from replacement input (`MonitoredLocationContactValue`).
