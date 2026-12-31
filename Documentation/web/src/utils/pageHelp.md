# `pageHelp`

**Source:** [`web/src/utils/pageHelp.ts`](../../../../web/src/utils/pageHelp.ts)

Defines the help overview and topic text for workspace pages, including what each page or action does and does not do. Each topic can be limited by a tab, a set of tabs, required action permissions, or at least one of several action permissions.

`resolvePageHelp` checks the route's page permission first. A user without that permission receives an access-denied overview with no topics. For accessible pages, it filters topics against the tabs the user can open and the action grants they hold. Protected-page overview text also states that help does not grant access and that the server checks actions. Unknown paths receive a page-not-found definition; callers may supply a fallback title.

[`PageHelp`](../components/PageHelp.md) renders the result. These checks control help visibility only and do not replace route or API authorization.
