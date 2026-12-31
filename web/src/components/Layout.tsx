import { lazy, Suspense, useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { Menu as HMenu, MenuButton, MenuItem, MenuItems } from "@headlessui/react";
import { ChevronDown, Eye, GripVertical, LogOut, Menu, PanelLeftClose, PanelLeftOpen, Star, UserRound, X } from "lucide-react";
import { useAuth } from "../utils/AuthContext";
import { hasActionPermission, hasPagePermission } from "../utils/permissions";
import { ACCOUNT_PATH, NAV_GROUPS, PAGE_PERMISSION_MAP, PAGE_ROUTES, ROUTE_TITLES, homePath, type PageRoute } from "../utils/routeConfig";
import { cx } from "../utils/cx";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import api, { getApiErrorMessage } from "../utils/api";
import { signalAuthUserRefresh } from "../utils/AuthContext";
import { addFavorite, moveFavorite, useActiveTab, type Favorite } from "../utils/favorites";
import { PAGE_TABS, tabPermissionFor, visibleTabs } from "../utils/pageTabs";
import { Button } from "./ui/Button";
import { Tooltip } from "./ui/Tooltip";
import { ClockWidget } from "./widgets/ClockWidget";
import { CloudWidget } from "./widgets/CloudWidget";
import { CoreServicesWidget } from "./widgets/CoreServicesWidget";
import { SystemMarquee } from "./SystemMarquee";
import { dismissToast, toast } from "../utils/toast";
import { getShadowRoles, stopShadow } from "../utils/shadow";
import { DEFAULT_BRANDING, getBrandIcon, useBranding } from "../utils/branding";
import { BrandMark } from "./BrandMark";
import { PageHelp } from "./PageHelp";

const RECOVERY_PROMPT_STATES = ["missing", "unverified", "pending_approval", "pending_verification"];

const preloadAccount = () => void import("../pages/AccountSettingsPage");
// Loaded on first open: its Headless UI Dialog/Combobox code stays out of the main bundle.
const CommandPalette = lazy(() => import("./CommandPalette").then(module => ({ default: module.CommandPalette })));

const RECOVERY_TOAST = "recovery-email-reminder";
const RECOVERY_DISMISSED_KEY = "noc_recovery_reminder_dismissed";
const NAV_COLLAPSED_KEY = "noc_nav_collapsed";

/**
 * Account-recovery reminder toast for individual accounts without a verified recovery email.
 * Dismissing it hides it for the rest of the browser session (per status); it clears itself once the email is verified.
 */
function RecoveryEmailReminder({ user }: { user: NonNullable<ReturnType<typeof useAuth>["user"]> }) {
  const status = String(user.recovery_email_status || (!user.email ? "missing" : "unverified"));
  const show = user.account_type !== "display" && RECOVERY_PROMPT_STATES.includes(status);
  const pendingEmail = user.pending_email;

  useEffect(() => {
    if (!show || sessionStorage.getItem(RECOVERY_DISMISSED_KEY) === status) {
      dismissToast(RECOVERY_TOAST);
      return;
    }
    const pending = status === "pending_approval" || status === "pending_verification";
    toast({
      key: RECOVERY_TOAST,
      tone: pending ? "info" : "warning",
      title: "Account recovery email",
      message: status === "pending_approval"
        ? `Your request for ${pendingEmail || "a recovery email"} is awaiting user-administrator approval.`
        : status === "pending_verification"
          ? `Your request was approved. Verify ${pendingEmail || "the new email address"} to make it your recovery email.`
          : "Add a recovery email so you can reset your password if you forget it.",
      action: pending ? undefined : { label: "Add it in Account settings", href: `#${ACCOUNT_PATH}?tab=recovery` },
      duration: null,
      onDismiss: () => sessionStorage.setItem(RECOVERY_DISMISSED_KEY, status),
    });
    // Signing out unmounts the shell; do not leave the reminder on the login screen.
    return () => dismissToast(RECOVERY_TOAST);
  }, [show, status, pendingEmail]);

  return null;
}

/**
 * Workspace shell: permission-filtered navigation rail, header, and scrolling content region.
 * Below `lg` the rail is an off-canvas drawer; at `3xl`/`4xl` it widens for widescreen displays. At `lg` and up it can
 * collapse to icons only (remembered per browser), with each label shown as a tooltip.
 */
export function Layout({ children }: { children: ReactNode }) {
  const { user, logout, refreshUser } = useAuth();
  const branding = useBranding().data ?? DEFAULT_BRANDING;
  const queryClient = useQueryClient();
  const showCloud = hasPagePermission(user, "Threat Telemetry") && hasActionPermission(user, "tab.threat-telemetry.cloud");
  const { pathname, search } = useLocation();
  const [navOpen, setNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem(NAV_COLLAPSED_KEY) === "1");
  const toggleCollapsed = () => setCollapsed(value => {
    localStorage.setItem(NAV_COLLAPSED_KEY, value ? "0" : "1");
    return !value;
  });
  const closeNav = () => setNavOpen(false);
  // Collapsed styling applies only at lg+; the small-screen drawer always shows labels. Collapse is instant (no width
  // animation); labels are hidden and clipped rather than removed so the icons keep their position.
  const hideWhenCollapsed = collapsed ? "lg:pointer-events-none lg:opacity-0" : "";
  const currentRoute = PAGE_ROUTES.find(route => route.path === pathname);
  const pageTitle = currentRoute
    ? branding.module_labels[currentRoute.brandingKey] || currentRoute.label || currentRoute.page
    : ROUTE_TITLES[pathname] ?? "Workspace";
  const displayName = user?.full_name || user?.username || "";
  const initials = displayName.split(/\s+/).map(part => part[0]).join("").slice(0, 2).toUpperCase();
  const auditPage = PAGE_PERMISSION_MAP[pathname] ?? (pathname === ACCOUNT_PATH ? "Account settings" : null);
  const auditTabs = user && PAGE_TABS[pathname] ? visibleTabs(user, PAGE_TABS[pathname]) : [];
  const requestedAuditTab = new URLSearchParams(search).get("tab");
  const auditTab = auditTabs.find(tab => tab.id === requestedAuditTab) ?? auditTabs[0];
  const auditTabPermission = auditTab ? tabPermissionFor(pathname, auditTab.id) : null;
  const auditVisitKey = user && auditPage ? `${user.username}:${pathname}:${auditTab?.id ?? ""}` : null;
  const lastAuditVisit = useRef<string | null>(null);
  // A new page or tab starts at the top; the shared scroller otherwise kept the previous view's position.
  const mainRef = useRef<HTMLElement>(null);
  const tabParam = new URLSearchParams(search).get("tab");
  useEffect(() => { mainRef.current?.scrollTo({ top: 0 }); }, [pathname, tabParam]);

  useEffect(() => {
    if (!user || !auditPage || !auditVisitKey || lastAuditVisit.current === auditVisitKey) return;
    lastAuditVisit.current = auditVisitKey;
    void api.post("/audit-log/access", {
      page: auditPage,
      route: pathname,
      tab_id: auditTab?.id ?? null,
      tab_label: auditTab?.label ?? null,
      tab_permission: auditTabPermission,
    }).then(() => queryClient.invalidateQueries({ queryKey: ["audit-log"] })).catch(() => undefined);
  }, [auditPage, auditTab?.id, auditTab?.label, auditTabPermission, auditVisitKey, pathname, queryClient, user]);

  // Ctrl+K or Cmd+K toggles the quick-open palette on every platform; `code` keeps it working on non-QWERTY layouts.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.code !== "KeyK" || !(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey) return;
      event.preventDefault();
      setPaletteOpen(value => !value);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!navOpen) return;
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") setNavOpen(false); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navOpen]);

  const canSee = (route: PageRoute) => hasPagePermission(user, route.page) && (route.visible?.(user) ?? true);
  const groups = NAV_GROUPS
    .map(group => ({
      ...group,
      label: branding.department_names[group.brandingKey] || group.label,
      routes: group.routes.filter(canSee).map(route => ({
        ...route,
        label: branding.module_labels[route.brandingKey] || route.label || route.page,
        icon: getBrandIcon(branding.module_icons[route.brandingKey]),
      })),
    }))
    .filter(group => group.routes.length > 0);

  // Starred views: the current page plus the tab it shows (tabbed pages publish theirs via useTabParam).
  const activeTab = useActiveTab(state => state.activeTab);
  const saveFavorites = useMutation({
    mutationFn: (favorites: Favorite[]) => api.post("/auth/update-favorites", { favorites }),
    onSuccess: () => { signalAuthUserRefresh(); return refreshUser(); },
    onError: error => toast({ tone: "danger", title: "Starred not saved", message: getApiErrorMessage(error, "Your starred pages could not be saved.") }),
  });
  const currentTab = activeTab?.path === pathname ? activeTab : null;
  const currentTo = currentTab ? `${pathname}?tab=${currentTab.id}` : pathname;
  const canStar = pathname in ROUTE_TITLES && pathname !== "/ui-kit";
  // Starred tabs show the parent page's icon and the tab name, in the user's saved order.
  // Show the list being saved until the refreshed user arrives.
  const savedList = (saveFavorites.isPending ? saveFavorites.variables : user?.favorites) ?? [];
  const favorites = savedList.flatMap(favorite => {
    const route = PAGE_ROUTES.find(item => item.path === favorite.path);
    const icon = favorite.path === ACCOUNT_PATH ? Star : route && canSee(route) ? getBrandIcon(branding.module_icons[route.brandingKey]) : null;
    if (!icon) return [];
    const page = route
      ? branding.module_labels[route.brandingKey] || route.label || route.page
      : ROUTE_TITLES[favorite.path] ?? favorite.path;
    return [{ to: favorite.to, icon, label: favorite.tab ?? page, fullLabel: favorite.tab ? `${page} · ${favorite.tab}` : page }];
  });
  const starred = favorites.some(favorite => favorite.to === currentTo);
  const toggleStar = () => saveFavorites.mutate(starred
    ? savedList.filter(favorite => favorite.to !== currentTo)
    : addFavorite(savedList, { to: currentTo, path: pathname, tab: currentTab?.label ?? null }));
  // Reordering: drag a star onto another, or Alt+Up/Down on the highlighted star.
  const [dragging, setDragging] = useState<string | null>(null);
  const [dropTarget, setDropTarget] = useState<string | null>(null);
  const reorder = (to: string, target: string) => {
    const next = moveFavorite(savedList, to, target);
    if (next !== savedList) saveFavorites.mutate(next);
  };

  const paletteItems = [
    ...favorites.map(({ to, fullLabel, icon }) => ({ to, label: fullLabel, hint: "Starred", icon })),
    ...groups.flatMap(group => group.routes.map(route => ({ to: route.path, label: route.label ?? route.page, hint: group.label, icon: route.icon }))),
    { to: ACCOUNT_PATH, label: "Account settings", hint: "Account", icon: UserRound },
    // Child pages: each page's tabs the user may open, hinted with the parent page name.
    ...[...groups.flatMap(group => group.routes), { path: ACCOUNT_PATH, page: "Account settings", label: undefined, icon: UserRound }]
      .flatMap(route => PAGE_TABS[route.path] ? visibleTabs(user, PAGE_TABS[route.path]).map(tab => ({
        to: `${route.path}?tab=${tab.id}`, label: tab.label, hint: route.label ?? route.page, icon: tab.icon ?? route.icon,
      })) : []),
  ];

  const accountLink = (
    <NavLink
      to={ACCOUNT_PATH}
      aria-label={collapsed ? "Account settings" : undefined}
      onClick={closeNav}
      onMouseEnter={preloadAccount}
      onFocus={preloadAccount}
      className={({ isActive }) => `flex min-w-0 flex-1 items-center gap-3 rounded-md px-1.5 py-1.5 transition-colors duration-150 hover:bg-surface-raised ${isActive ? "bg-surface-raised" : ""}`}
    >
      <span className="grid size-8 shrink-0 place-items-center rounded-full bg-surface-raised text-[11px] font-bold text-fg ring-1 ring-line" aria-hidden>{initials}</span>
      <span className={`min-w-0 flex-1 ${hideWhenCollapsed}`}>
        <span className="block truncate text-xs font-semibold text-fg">{displayName}</span>
        <span className="mt-0.5 block truncate text-[10px] text-fg-muted">Account settings</span>
      </span>
    </NavLink>
  );

  return (
    <div className="flex h-dvh bg-canvas font-sans text-fg antialiased"
      style={{ "--brand-primary": branding.primary_color, "--brand-accent": branding.accent_color } as CSSProperties}>
      <div
        className={`fixed inset-0 z-40 bg-black/50 backdrop-blur-[2px] transition-opacity duration-300 lg:hidden ${navOpen ? "opacity-100" : "pointer-events-none opacity-0"}`}
        onClick={closeNav}
        aria-hidden
      />

      <aside
        id="app-nav"
        aria-label="Workspace navigation"
        className={`fixed inset-y-0 left-0 z-50 flex w-[min(17rem,85vw)] shrink-0 cursor-default flex-col select-none overflow-x-clip border-r border-line bg-surface px-4 py-5 transition-[translate,visibility] duration-300 ease-snappy lg:static lg:visible lg:translate-x-0 lg:px-2.5 ${collapsed ? "lg:w-16" : "lg:w-58 3xl:w-63 4xl:w-70"} ${navOpen ? "translate-x-0" : "invisible -translate-x-full"}`}
      >
        <div className="flex items-center gap-3 px-2 lg:px-1">
          <NavLink to={homePath(user)} onClick={closeNav} aria-label="Go to your home page" title="Go to your home page"
            className="grid size-9 shrink-0 place-items-center overflow-hidden rounded-lg border no-underline transition-opacity hover:opacity-90 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent-cyan"
            style={{ borderColor: `${branding.accent_color}80`, backgroundColor: branding.primary_color, color: "#ffffff" }}>
            <BrandMark branding={branding} variant="favicon" className="size-5 max-h-8 max-w-8 object-contain" />
          </NavLink>
          <span className={`min-w-0 leading-tight whitespace-nowrap ${hideWhenCollapsed}`}>
            <strong className="block truncate text-sm font-bold tracking-[.04em]">{branding.organization_name}</strong>
            <span className="mt-0.5 block truncate text-[10px] tracking-[.08em] text-fg-muted">{branding.application_name}</span>
          </span>
          <Button variant="ghost" size="icon-sm" icon={X} onClick={closeNav} aria-label="Close navigation" className="ml-auto lg:hidden" />
        </div>

        <nav className="-mx-1 mt-6 min-h-0 flex-1 overflow-x-hidden overflow-y-auto px-1">
          {/* One Starred entry: a dropdown of starred views, so it takes one row in the drawer and one icon in the rail. */}
          <HMenu as="div" className="mb-4 border-t border-line pt-4">
            {({ open }) => {
              const button = (
                <MenuButton aria-label={collapsed ? `Starred (${favorites.length})` : undefined}
                  className={`flex h-10 w-full items-center gap-3 rounded-md border-l-2 px-3 text-[13px] transition-[color,background-color,border-color] duration-150 ${favorites.some(favorite => favorite.to === currentTo)
                    ? "border-accent-cyan bg-surface-raised font-semibold text-fg"
                    : "border-transparent text-fg-secondary hover:bg-surface-raised hover:text-fg"} ${open ? "bg-surface-raised text-fg" : ""}`}>
                  <Star className="size-[17px] shrink-0" strokeWidth={1.7} aria-hidden />
                  <span className={`flex-1 truncate text-left ${hideWhenCollapsed}`}>Starred</span>
                  <span className={`text-[11px] text-fg-muted tabular-nums ${hideWhenCollapsed}`}>{favorites.length || ""}</span>
                  <ChevronDown className={cx("size-3.5 shrink-0 text-fg-muted transition-transform duration-150", open && "rotate-180", hideWhenCollapsed)} aria-hidden />
                </MenuButton>
              );
              return (
                <>
                  {collapsed ? <Tooltip content="Starred" side="right">{button}</Tooltip> : button}
                  <MenuItems anchor={collapsed ? { to: "right start", gap: 8 } : { to: "bottom start", gap: 4 }} transition
                    className={`z-[1200] grid max-h-[60vh] min-w-56 overflow-y-auto border border-line bg-card p-1 shadow-lg transition duration-100 ease-out focus:outline-none data-closed:opacity-0 ${collapsed ? "" : "w-(--button-width)"}`}
                    onKeyDownCapture={event => {
                      if (!event.altKey || (event.key !== "ArrowUp" && event.key !== "ArrowDown")) return;
                      // Capture phase, so the menu does not also move the highlight.
                      event.preventDefault();
                      event.stopPropagation();
                      const to = event.currentTarget.querySelector<HTMLElement>("[data-focus]")?.dataset.favorite;
                      const index = favorites.findIndex(favorite => favorite.to === to);
                      const neighbor = favorites[index + (event.key === "ArrowUp" ? -1 : 1)];
                      if (to && index >= 0 && neighbor) reorder(to, neighbor.to);
                    }}>
                    {favorites.length === 0 ? (
                      <p className="px-2.5 py-2 text-[11px] text-fg-muted">Nothing starred yet. Use the star beside the page title to add the current page or tab.</p>
                    ) : favorites.map(({ to, label, fullLabel, icon: Icon }) => (
                      <MenuItem key={to}>
                        <NavLink to={to} onClick={closeNav} aria-label={fullLabel} title={fullLabel !== label ? fullLabel : undefined}
                          aria-current={to === currentTo ? "page" : undefined}
                          data-favorite={to}
                          draggable={favorites.length > 1}
                          onDragStart={event => { event.dataTransfer.effectAllowed = "move"; event.dataTransfer.setData("text/plain", to); setDragging(to); }}
                          onDragOver={event => { if (dragging && dragging !== to) { event.preventDefault(); setDropTarget(to); } }}
                          onDragLeave={() => setDropTarget(target => target === to ? null : target)}
                          onDrop={event => { event.preventDefault(); if (dragging) reorder(dragging, to); }}
                          onDragEnd={() => { setDragging(null); setDropTarget(null); }}
                          className={cx("group flex h-9 items-center gap-3 rounded-sm px-2.5 text-[13px] data-focus:bg-surface-raised data-focus:text-fg",
                            to === currentTo ? "font-semibold text-fg" : "text-fg-secondary",
                            dragging === to && "opacity-50", dropTarget === to && "ring-1 ring-accent-cyan")}>
                          <Icon className="size-4 shrink-0" strokeWidth={1.7} aria-hidden />
                          <span className="min-w-0 flex-1 truncate">{label}</span>
                          {favorites.length > 1 && <GripVertical className="size-3.5 shrink-0 cursor-grab text-fg-muted opacity-0 group-hover:opacity-100 group-data-focus:opacity-100" aria-hidden />}
                        </NavLink>
                      </MenuItem>
                    ))}
                    {favorites.length > 1 && (
                      <p className="mt-1 border-t border-line px-2.5 pt-1.5 pb-1 text-[10px] text-fg-muted">Drag, or press Alt+↑/↓, to reorder</p>
                    )}
                  </MenuItems>
                </>
              );
            }}
          </HMenu>
          {groups.map(group => (
            <div key={group.label} className="mb-4 border-t border-line pt-4">
              <p className={`mb-2 max-h-6 overflow-hidden px-3 text-[10px] font-semibold tracking-[.13em] whitespace-nowrap text-fg-muted uppercase ${collapsed ? "lg:mb-0 lg:max-h-0 lg:opacity-0" : ""}`}>{group.label}</p>
              {group.routes.map(({ path, page, label: navLabel, icon: Icon, load }) => {
                const name = navLabel ?? page;
                const link = (
                  <NavLink
                    key={path}
                    to={path}
                    end
                    aria-label={collapsed ? name : undefined}
                    onClick={closeNav}
                    onMouseEnter={() => void load()}
                    onFocus={() => void load()}
                    className={({ isActive }) => `group flex h-10 items-center gap-3 rounded-md border-l-2 px-3 text-[13px] transition-[color,background-color,border-color] duration-150 ${isActive
                      ? "border-accent-cyan bg-surface-raised font-semibold text-fg"
                      : "border-transparent text-fg-secondary hover:bg-surface-raised hover:text-fg"}`}
                    style={({ isActive }) => isActive
                      ? { borderLeftColor: branding.accent_color, backgroundColor: `${branding.accent_color}12` }
                      : undefined}
                  >
                    <Icon className="size-[17px] shrink-0" strokeWidth={1.7} aria-hidden />
                    <span className={`truncate ${hideWhenCollapsed}`}>{name}</span>
                  </NavLink>
                );
                return collapsed ? <Tooltip key={path} content={name} side="right">{link}</Tooltip> : link;
              })}
            </div>
          ))}
        </nav>

        <div className="border-t border-line pt-4">
          <div className={`flex items-center gap-1 ${collapsed ? "lg:flex-col lg:items-stretch" : ""}`}>
            {collapsed ? <Tooltip content={`${displayName} · Account settings`} side="right">{accountLink}</Tooltip> : accountLink}
            <Button variant="ghost" size="icon-sm" icon={LogOut} onClick={logout} aria-label="Log out" className={collapsed ? "lg:self-center" : undefined} />
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {getShadowRoles().length > 0 && (
          <div role="status" className="flex shrink-0 items-center gap-3 border-b border-accent-yellow/40 bg-accent-yellow/10 px-4 py-1.5 text-xs text-fg sm:px-6">
            <Eye className="size-4 shrink-0 text-accent-yellow" aria-hidden />
            <span className="min-w-0 truncate">
              {user?.shadow ? <>Previewing as <strong>{(user.roles ?? []).join(", ") || "no roles"}</strong>. Actions still run as you, limited to this access.</>
                : <>Preview requested for <strong>{getShadowRoles().join(", ")}</strong> but not applied: only full administrators can preview roles.</>}
            </span>
            <Button size="sm" className="ml-auto shrink-0" onClick={stopShadow}>Stop preview</Button>
          </div>
        )}
        <SystemMarquee />
        {/* Status bar: where you are, platform health, and the clock. */}
        <header className="flex h-14 shrink-0 cursor-default items-center gap-3 border-b border-line bg-surface select-none px-4 sm:px-6 3xl:h-16 3xl:px-10 4xl:px-16">
          <Button variant="ghost" size="icon" icon={Menu} onClick={() => setNavOpen(true)} aria-label="Open navigation"
            aria-expanded={navOpen} aria-controls="app-nav" className="-ml-1 lg:hidden" />
          <Button variant="ghost" size="icon" icon={collapsed ? PanelLeftOpen : PanelLeftClose} onClick={toggleCollapsed}
            aria-label={collapsed ? "Expand navigation" : "Collapse navigation to icons"} aria-pressed={collapsed} className="-ml-1 hidden lg:inline-flex" />
          <div className="flex min-w-0 items-center gap-2 text-xs">
            <span className="hidden text-fg-muted sm:inline">{branding.application_name}</span>
            <span className="hidden text-line sm:inline" aria-hidden>/</span>
            <strong key={pageTitle} className="animate-fade-in truncate font-semibold text-fg">{pageTitle}</strong>
            <PageHelp pageTitle={pageTitle} />
            {canStar && (
              <Button variant="ghost" size="icon-sm" onClick={toggleStar} aria-pressed={starred}
                aria-label={starred ? "Remove from Starred" : "Add to Starred"}>
                <Star className={cx("size-3.5", starred && "fill-current text-accent-yellow")} aria-hidden />
              </Button>
            )}
          </div>
          <div className="ml-auto flex items-center gap-2 sm:gap-4">
            <div role="group" aria-label="System status" className="flex items-center gap-1 sm:gap-3">
              {showCloud && <CloudWidget />}
              <CoreServicesWidget showLiveFeed={hasPagePermission(user, "AIOps RCA")} showCloud={showCloud} />
            </div>
            <span className="h-7 w-px bg-line" aria-hidden />
            <ClockWidget />
          </div>
        </header>

        {/* relative: absolutely positioned descendants (sr-only labels) stay inside this scroller instead of growing the document. */}
        <main ref={mainRef} className="relative min-h-0 flex-1 overflow-auto">
          {user && <RecoveryEmailReminder user={user} />}
          {paletteOpen && <Suspense fallback={null}><CommandPalette onClose={() => setPaletteOpen(false)} items={paletteItems} /></Suspense>}
          {children}
        </main>
      </div>
    </div>
  );
}
