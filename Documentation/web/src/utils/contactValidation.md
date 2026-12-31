# `contactValidation`

**Source:** [`web/src/utils/contactValidation.ts`](../../../../web/src/utils/contactValidation.ts)

Provides client-side validation for contact names, phone numbers, and email addresses. The limits are 128, 64, and 254 string units respectively. Control characters are rejected before whitespace is trimmed; an empty or whitespace-only value is allowed so optional fields can be left blank.

Email values must match the module's single-address pattern. Phone values may include a leading `+`, common spaces, dots, hyphens, and one balanced parenthesis pair. An optional extension may use `ext`, `ext.`, `x`, or `#`. The number must contain 7–15 digits, excluding the extension.

The function returns the first validation message or `undefined` when the field is valid. It mirrors server rules to provide immediate feedback; the server remains the final validator.
