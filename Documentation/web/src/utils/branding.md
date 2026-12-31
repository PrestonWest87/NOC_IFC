# `branding`

**Source:** [`web/src/utils/branding.ts`](../../../../web/src/utils/branding.ts)

Defines the branding response type, stable department/module keys, curated Lucide icon allowlist, and `DEFAULT_BRANDING`. `useBranding()` queries the public `GET /system/branding` endpoint with a five-minute stale time and one retry. The response carries separate dark-/light-background logos and the favicon data URL; `logo_data_url` is retained as a light-logo compatibility alias. `getBrandIcon` falls back to the map icon for unknown values; `getBrandedModuleLabel` maps the existing route title to its configured module label.

Brand settings affect the application/auth shell and print documents; they do not alter permission identifiers, routes, themes, or risk/status colors. Editors and API validation are described in [Branding Settings](../../../reference/WORKSPACE_BEHAVIOR.md#application-settings).
