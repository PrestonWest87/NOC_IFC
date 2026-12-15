# `NocIfc.Api/Contracts/RegistrationRequest.cs`

**Source:** [`src/NocIfc.Api/Contracts/RegistrationRequest.cs`](../../../../src/NocIfc.Api/Contracts/RegistrationRequest.cs)

## Registration contract

`RegistrationRequest` binds `token`, `password`, `full_name`, `job_title`, `contact_info`, `default_shift`, and `theme`. Profile fields default to empty strings; shift defaults to `No Shift`, theme to `standard`. `ToInput()` transfers values to the application command without validation or token hashing at the HTTP layer.

`RegistrationInviteResponse` projects only username, role, invitation email, and expiration; it never includes token hash or raw token. The raw capability is supplied separately in the registration URL/validation request. See [`AuthenticationController`](../Controllers/AuthenticationController.md) and [`AuthenticationService`](../../NocIfc.Application/Features/Identity/AuthenticationService.md).
