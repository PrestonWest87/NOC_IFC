# `AddIncidentDialog.tsx`

**Source:** [`web/src/pages/fiber-incidents/AddIncidentDialog.tsx`](../../../../../web/src/pages/fiber-incidents/AddIncidentDialog.tsx)

This shared Headless UI dialog uses a five-step wizard: outage endpoints, on-site contact, circuits, initial staffing, and review.

### Initial staffing

Staffing groups use the Companies & Crew Types configuration. Each group has a crew count from 1–500, one to 20 unique roster lead names, and a primary lead contact. The contact name may be blank, but a valid phone number or one email address is required. A crew type can appear only once per incident. Initial staffing is optional.

### Validation and navigation

The form uses `noValidate`. `stepErrors` validates the current step in code:

- start time, A/Z locations, distinct start/end stations, and a route the picker has not confirmed as `INVALID`;
- contact name, phone or email, and email format;
- configured crew type, count, roster, and primary lead contact.

Pressing **Next** shows each error under its field through `Field`'s `error` prop and moves focus to the first invalid field. Errors update as fields are corrected. Enter advances to the next step.

The endpoints step uses [`FiberRouteEndpointPicker`](FiberRouteEndpointPicker.md) in its wide layout. If **Create incident** rejects a route, the dialog returns to the endpoints step and shows the server's message.

The dialog is not `dismissible`, so Escape and backdrop clicks cannot discard entered values. **Cancel** and the close button still close it. Circuits use `SearchableMultiSelect`.

Nothing is posted until the user selects **Create incident** on the review step. The dialog converts the local `datetime-local` value to an explicit UTC ISO timestamp before posting. Server contact-validation errors map to the affected group fields and leave entered values intact.
