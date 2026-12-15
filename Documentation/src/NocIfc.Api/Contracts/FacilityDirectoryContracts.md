# `NocIfc.Api/Contracts/FacilityDirectoryContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/FacilityDirectoryContracts.cs`](../../../../src/NocIfc.Api/Contracts/FacilityDirectoryContracts.cs)

## Location and contact DTOs

`MonitoredLocationResponse` exposes site identity, location/type/district/priority, SPC risk, maintenance, escalation/dispatch times, and status-modification metadata. `LocationImportRequest` supports legacy `type` and current `loc_type` fields and accepts coordinates as JSON numbers or invariant numeric strings; `FacilityDirectoryCommands` validates finite geographic ranges/defaults. `LocationEditRequest` maps ID and patch fields; its ID must be an integer and coordinates may be numeric or numeric strings.

`SiteContactsUpdateRequest`/`SiteContactRequest` reject unknown fields and require an explicit list of row objects. `SiteContactResponse` includes stable sort order; read/update wrappers provide status plus the current ordered contact list. Name/phone/email/count validation and administrator policy are in `FacilityDirectoryCommands`, not the DTO. The shared location response intentionally omits contacts; only dedicated administrator contact endpoints return them.
