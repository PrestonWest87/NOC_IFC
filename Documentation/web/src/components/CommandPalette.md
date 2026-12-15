# Component: `CommandPalette`

**Source:** [`web/src/components/CommandPalette.tsx`](../../../../web/src/components/CommandPalette.tsx)

Quick-open palette rendered by [`Layout`](Layout.md). **Ctrl+K** or **Cmd+K** opens it from anywhere in the signed-in app on any operating system and closes it again; Escape and a backdrop click also close it. The shell matches `KeyboardEvent.code` (`KeyK`), so the shortcut works on non-QWERTY layouts. The hint row shows `⌘K` on Apple devices and `Ctrl+K` elsewhere.

It is a Headless UI `Dialog` (focus trapped and restored, z-index 1100) holding a `Combobox` with a static list: arrow keys move, Enter opens the highlighted destination. The shell lazy-loads the component on first open and mounts it only while open, so its Headless UI code stays out of the main bundle and the query starts empty each time.

Props: `onClose` and `items` (`{ to, label, hint, icon }`). The shell passes, in order:

1. The user's starred views (full `<page> · <tab>` label, hint `Starred`).
2. Every sidebar page the user can open (hint is the navigation group), then Account settings.
3. Every tab or settings section of those pages that the user can open (label is the tab, hint is the parent page, link is `<path>?tab=<id>`), from [`pageTabs`](../utils/pageTabs.md).

A query matches when every space-separated term appears in the label or hint, in any order and ignoring case: `grid haz` finds Regional Grid's Hazard analytics tab, `users` finds Administration's Users & roles section, and `operations` lists the Operations group.
