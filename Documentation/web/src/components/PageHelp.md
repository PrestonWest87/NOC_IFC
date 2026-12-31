# `PageHelp`

**Source:** [`web/src/components/PageHelp.tsx`](../../../../web/src/components/PageHelp.tsx)

Shows help for the current route in a dialog. A caller may supply a `helpPath` or `pageTitle`; otherwise the component uses the current route and the title in its help definition.

When opened from a URL-backed tab, the dialog selects the topic for that tab when one exists. It also offers a page overview and lets the user move between the topics available to their current permissions. Closing the dialog does not change the route or page data.

Topic definitions and permission filtering are in [`pageHelp.ts`](../utils/pageHelp.md). This UI filter improves relevance; server-side authorization remains authoritative.
