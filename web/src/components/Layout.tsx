import { useEffect, useState, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { ChevronRight, LogOut, Map as MapIcon, Menu, Moon, Sun, X } from "lucide-react";
import { useAuth } from "../utils/AuthContext";
import { hasPagePermission } from "../utils/permissions";
import { ACCOUNT_PATH, NAV_GROUPS, ROUTE_TITLES } from "../utils/routeConfig";
import { useAppStore } from "../store/useAppStore";
import { selectTheme, useThemeStore } from "../utils/theme";
import { Button } from "./ui/Button";
import { StatusDot } from "./ui/Badge";
import { dismissToast, toast } from "../utils/toast";

const LIGHT_THEMES = new Set(["standard-light", "paper-light"]);
const RECOVERY_PROMPT_STATES = ["missing", "unverified", "pending_approval", "pending_verification"];
const clockFormat = new Intl.DateTimeFormat("en-US", {
  timeZone: "America/Chicago", hour: "numeric", minute: "2-digit", timeZoneName: "short",
});

/** Central Time wall clock; isolated so its tick re-renders nothing else. */
function CentralClock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 15_000);
    return () => clearInterval(timer);
  }, []);
  return <time dateTime={now.toISOString()} className="tabular-nums">{clockFormat.format(now)}</time>;
}

/** Header button that switches between the Standard dark and light palettes. */
function ThemeToggle({ signedIn }: { signedIn: boolean }) {
  const isLight = LIGHT_THEMES.has(useThemeStore((state) => state.theme));
  const Icon = isLight ? Moon : Sun;
  return (
    <Button
      variant="ghost"
      size="icon"
      onClick={() => selectTheme(isLight ? "standard" : "standard-light", signedIn)}
      aria-label={isLight ? "Switch to dark appearance" : "Switch to light appearance"}
      title={isLight ? "Dark appearance" : "Light appearance"}
    >
      <Icon key={isLight ? "moon" : "sun"} className="size-4 animate-icon-swap" aria-hidden />
    </Button>
  );
}

/** Realtime AIOps feed state, shown only to users whose role opens the socket. */
function FeedStatus() {
  const connected = useAppStore((state) => state.connected);
  return (
    <div role="status" className="px-2">
      <StatusDot tone={connected ? "success" : "warning"} pulse className="font-semibold">
        {connected ? "Live feed connected" : "Live feed reconnecting"}
      </StatusDot>
    </div>
  );
}

const preloadAccount = () => void import("../pages/AccountSettingsPage");

const RECOVERY_TOAST = "recovery-email-reminder";
const RECOVERY_DISMISSED_KEY = "noc_recovery_reminder_dismissed";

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
 * Below `lg` the rail is an off-canvas drawer; at `3xl`/`4xl` it widens for widescreen displays.
 */
export function Layout({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  const { pathname } = useLocation();
  const [navOpen, setNavOpen] = useState(false);
  const closeNav = () => setNavOpen(false);
  const pageTitle = ROUTE_TITLES[pathname] ?? "Workspace";
  const displayName = user?.full_name || user?.username || "";
  const initials = displayName.split(/\s+/).map(part => part[0]).join("").slice(0, 2).toUpperCase();

  useEffect(() => {
    if (!navOpen) return;
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") setNavOpen(false); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navOpen]);

  const groups = NAV_GROUPS
    .map(group => ({ ...group, routes: group.routes.filter(route => hasPagePermission(user, route.page) && (route.visible?.(user) ?? true)) }))
    .filter(group => group.routes.length > 0);

  return (
    <div className="flex h-dvh bg-canvas font-sans text-fg antialiased">
      <div
        className={`fixed inset-0 z-40 bg-black/50 backdrop-blur-[2px] transition-opacity duration-300 lg:hidden ${navOpen ? "opacity-100" : "pointer-events-none opacity-0"}`}
        onClick={closeNav}
        aria-hidden
      />

      <aside
        id="app-nav"
        aria-label="Workspace navigation"
        className={`fixed inset-y-0 left-0 z-50 flex w-[min(17rem,85vw)] shrink-0 flex-col border-r border-line bg-surface px-4 py-5 transition-[translate,visibility] duration-300 ease-snappy lg:static lg:visible lg:w-58 lg:translate-x-0 3xl:w-63 4xl:w-70 ${navOpen ? "translate-x-0" : "invisible -translate-x-full"}`}
      >
        <div className="flex items-center gap-3 px-2">
          <span className="grid size-9 shrink-0 place-items-center rounded-lg border border-accent-cyan/40 text-accent-cyan">
            <MapIcon className="size-5" strokeWidth={1.7} aria-hidden />
          </span>
          <span className="min-w-0 leading-tight">
            <strong className="block text-sm font-bold tracking-[.08em]">NOC INTELLIGENCE</strong>
            <span className="mt-0.5 block text-[10px] tracking-[.13em] text-fg-muted">FUSION CENTER</span>
          </span>
          <Button variant="ghost" size="icon-sm" icon={X} onClick={closeNav} aria-label="Close navigation" className="ml-auto lg:hidden" />
        </div>

        <nav className="-mx-1 mt-6 min-h-0 flex-1 overflow-y-auto px-1">
          {groups.map(group => (
            <div key={group.label} className="mb-4 border-t border-line pt-4">
              <p className="mb-2 px-3 text-[10px] font-semibold tracking-[.13em] text-fg-muted uppercase">{group.label}</p>
              {group.routes.map(({ path, page, label: navLabel, icon: Icon, load }) => (
                <NavLink
                  key={path}
                  to={path}
                  end
                  onClick={closeNav}
                  onMouseEnter={() => void load()}
                  onFocus={() => void load()}
                  className={({ isActive }) => `group flex h-10 items-center gap-3 rounded-md border-l-2 px-3 text-[13px] transition-[color,background-color,border-color] duration-150 ${isActive
                    ? "border-accent-cyan bg-surface-raised font-semibold text-fg"
                    : "border-transparent text-fg-secondary hover:bg-surface-raised hover:text-fg"}`}
                >
                  <Icon className="size-[17px] shrink-0 transition-transform duration-200 ease-snappy group-hover:translate-x-0.5" strokeWidth={1.7} aria-hidden />
                  <span className="truncate">{navLabel ?? page}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </nav>

        <div className="border-t border-line pt-4">
          {hasPagePermission(user, "AIOps RCA") && <FeedStatus />}
          <div className="mt-3 flex items-center gap-1">
            <NavLink
              to={ACCOUNT_PATH}
              onClick={closeNav}
              onMouseEnter={preloadAccount}
              onFocus={preloadAccount}
              title="Account settings"
              className={({ isActive }) => `group flex min-w-0 flex-1 items-center gap-3 rounded-md px-1.5 py-1.5 transition-colors duration-150 hover:bg-surface-raised ${isActive ? "bg-surface-raised" : ""}`}
            >
              <span className="grid size-8 shrink-0 place-items-center rounded-full bg-surface-raised text-[11px] font-bold text-fg ring-1 ring-line" aria-hidden>{initials}</span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-xs font-semibold text-fg">{displayName}</span>
                <span className="mt-0.5 block truncate text-[10px] text-fg-muted">Account settings</span>
              </span>
              <ChevronRight className="size-3.5 shrink-0 text-fg-muted transition-transform duration-200 ease-snappy group-hover:translate-x-0.5" aria-hidden />
            </NavLink>
            <Button variant="ghost" size="icon-sm" icon={LogOut} onClick={logout} aria-label="Log out" title="Log out" />
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-3 border-b border-line px-4 sm:px-6 3xl:px-10 4xl:px-16">
          <Button variant="ghost" size="icon" icon={Menu} onClick={() => setNavOpen(true)} aria-label="Open navigation"
            aria-expanded={navOpen} aria-controls="app-nav" className="-ml-1 lg:hidden" />
          <div className="flex min-w-0 items-center gap-2 text-xs">
            <span className="hidden text-fg-muted sm:inline">NOC IFC</span>
            <span className="hidden text-line sm:inline" aria-hidden>/</span>
            <strong key={pageTitle} className="animate-fade-in truncate font-semibold text-fg">{pageTitle}</strong>
          </div>
          <div className="ml-auto flex items-center gap-3 text-[11px] text-fg-secondary">
            <CentralClock />
            <span className="h-5 w-px bg-line" aria-hidden />
            <ThemeToggle signedIn={Boolean(user)} />
          </div>
        </header>

        <main className="min-h-0 flex-1 overflow-auto">
          {user && <RecoveryEmailReminder user={user} />}
          {children}
        </main>
      </div>
    </div>
  );
}
