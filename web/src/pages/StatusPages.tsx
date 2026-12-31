import type { ReactNode } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { ArrowLeft, Compass, Copy, House, Map as MapIcon, RefreshCw, RotateCw, ShieldOff, TriangleAlert, type LucideIcon } from "lucide-react";
import { PageShell } from "../components/ui/PageShell";
import { Button } from "../components/ui/Button";
import { useAuth } from "../utils/AuthContext";
import { homePath, PAGE_ROUTES, ROUTE_TITLES } from "../utils/routeConfig";
import { formatInChicago } from "../utils/timezone";
import { toast } from "../utils/toast";
import { cx } from "../utils/cx";
import { PageHelp } from "../components/PageHelp";

const TONES = {
  accent: "border-accent-cyan/40 text-accent-cyan",
  warning: "border-accent-yellow/40 text-accent-yellow",
  danger: "border-accent-red/40 text-accent-red",
};

/** Shared layout for the status pages: icon, status code, heading, explanation, actions, and optional copyable details. */
function StatusView({ icon: Icon, tone, code, title, description, actions, details, heading: Heading = "h2" }: {
  icon: LucideIcon;
  tone: keyof typeof TONES;
  code: string;
  title: string;
  description: ReactNode;
  actions: ReactNode;
  /** Plain-text diagnostics shown under "Technical details" with a copy button. */
  details?: string;
  heading?: "h1" | "h2";
}) {
  const copy = () => navigator.clipboard.writeText(details ?? "").then(
    () => toast({ tone: "success", title: "Details copied" }),
    () => toast({ tone: "danger", title: "Could not copy", message: "Select the text and copy it instead." }),
  );
  return (
    // In the shell it fills the content area; on the full-screen crash card (`h1`) it sizes to its content.
    <div className={cx("grid place-items-center px-4", Heading === "h2" ? "min-h-[min(640px,70dvh)] py-12" : "py-10")}>
      <div className="w-full max-w-md animate-fade-in text-center">
        <span className={cx("mx-auto grid size-12 place-items-center border", TONES[tone])}>
          <Icon className="size-6" strokeWidth={1.6} aria-hidden />
        </span>
        <p className="mt-5 font-mono text-[11px] font-semibold tracking-[.2em] text-fg-muted uppercase">{code}</p>
        <Heading className="mt-2 text-xl font-semibold tracking-[-.01em] text-fg">{title}</Heading>
        <p className="mt-2 text-[13px] leading-6 text-fg-secondary">{description}</p>
        <div className="mt-6 flex flex-wrap justify-center gap-2">{actions}</div>
        {details && (
          <details className="group mt-8 border border-line text-left">
            <summary className="cursor-pointer px-4 py-2.5 text-[11px] font-semibold text-fg-secondary select-none hover:text-fg">Technical details</summary>
            <div className="border-t border-line px-4 py-3">
              <pre className="max-h-48 overflow-auto font-mono text-[11px] leading-5 whitespace-pre-wrap text-fg-secondary">{details}</pre>
              <Button size="sm" variant="ghost" icon={Copy} onClick={copy} className="mt-2 -ml-2.5">Copy for support</Button>
            </div>
          </details>
        )}
      </div>
    </div>
  );
}

/** Primary "go to my start page" button, labeled with that page's name. */
function HomeButton() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const home = homePath(user);
  return <Button variant="primary" icon={House} onClick={() => navigate(home)}>Go to {ROUTE_TITLES[home] ?? "your workspace"}</Button>;
}

function BackButton() {
  const navigate = useNavigate();
  // `idx` is React Router's position in the session history; 0 means this tab opened directly on the page.
  return (window.history.state?.idx ?? 0) > 0 ? <Button icon={ArrowLeft} onClick={() => navigate(-1)}>Go back</Button> : null;
}

/** 404 for a signed-in user: an unknown `#/` path, rendered inside the app shell. */
export function NotFoundPage() {
  const { pathname } = useLocation();
  return (
    <PageShell title="Page not found">
      <StatusView icon={Compass} tone="accent" code="404 · Not found" title="This page doesn't exist"
        description={<>There is no page at <code className="font-mono text-fg">#{pathname}</code>. The address may be wrong, or the page may have moved. Use the navigation or go back.</>}
        actions={<><HomeButton /><BackButton /></>} />
    </PageShell>
  );
}

/** 403 for a page the user's permissions do not allow. The session stays active. */
export function AccessDeniedPage({ page }: { page: string }) {
  return (
    <div role="alert">
      <PageShell title={page}>
        <StatusView icon={ShieldOff} tone="warning" code="403 · Access denied" title={`You don't have access to ${PAGE_ROUTES.find(route => route.page === page)?.label ?? page}`}
          description={<>Your current access does not include <strong className="text-fg">{page}</strong>. Ask an administrator to review your permissions. You are still signed in.</>}
          actions={<><HomeButton /><BackButton /></>} />
      </PageShell>
    </div>
  );
}

/** Lazy page chunks fail to load after a deploy replaces their hashed file names. */
const isStaleChunk = (error: Error) =>
  /dynamically imported module|Importing a module script failed|error loading dynamically imported module|Failed to fetch dynamically/i.test(error.message);

function diagnostics(error: Error) {
  return [
    `Error: ${error.message}`,
    `Page: ${window.location.hash || "#/"}`,
    `Time: ${formatInChicago(new Date(), { dateStyle: "medium", timeStyle: "medium", timeZone: "America/Chicago" })} CT`,
    `Browser: ${navigator.userAgent}`,
  ].join("\n");
}

const reload = () => window.location.reload();

/** A page failed to render (or its code failed to load); shown inside the shell so navigation keeps working. */
export function PageErrorPage({ error }: { error: Error }) {
  if (isStaleChunk(error)) {
    return (
      <PageShell title="Update available">
        <StatusView icon={RefreshCw} tone="accent" code="Update available" title="A newer version is available"
          description="The application changed while this tab was open, so this page can't load. Reload to get the latest version."
          actions={<Button variant="primary" icon={RotateCw} onClick={reload}>Reload</Button>} />
      </PageShell>
    );
  }
  return (
    <PageShell title="Something went wrong">
      <StatusView icon={TriangleAlert} tone="danger" code="Error · Page failed" title="This page ran into a problem"
        description="This page ran into a problem. Reload to try again. If it keeps happening, copy the details below and send them to an administrator."
        actions={<><Button variant="primary" icon={RotateCw} onClick={reload}>Reload page</Button><HomeButton /></>}
        details={diagnostics(error)} />
    </PageShell>
  );
}

/**
 * Last-resort full-screen error for a failure outside the app shell (sign-in, recovery pages, or the shell itself).
 * The help button uses the router and current session only to show safe, generic error guidance.
 */
export function AppCrashScreen({ error }: { error: Error }) {
  const stale = isStaleChunk(error);
  return (
    <main className="grid min-h-dvh place-items-center bg-canvas px-4 font-sans text-fg antialiased">
      <div className="w-full max-w-xl border border-line bg-card px-6 sm:px-10">
        <div className="flex items-center gap-3 border-b border-line py-5">
          <span className="grid size-8 shrink-0 place-items-center border border-accent-cyan/40 text-accent-cyan">
            <MapIcon className="size-4" strokeWidth={1.7} aria-hidden />
          </span>
          <span className="leading-tight">
            <strong className="block text-[11px] tracking-[.1em]">NOC INTELLIGENCE</strong>
            <span className="text-[10px] tracking-[.13em] text-fg-muted">FUSION CENTER</span>
          </span>
          <PageHelp pageTitle="Application error" helpPath="/application-error" />
        </div>
        {stale ? (
          <StatusView heading="h1" icon={RefreshCw} tone="accent" code="Update available" title="A newer version is available"
            description="The application changed while this tab was open. Reload to get the latest version."
            actions={<Button variant="primary" icon={RotateCw} onClick={reload}>Reload</Button>} />
        ) : (
          <StatusView heading="h1" icon={TriangleAlert} tone="danger" code="Error · Application" title="The application stopped unexpectedly"
            description="Reload to try again. If it keeps happening, copy the technical details below and send them to an administrator."
            actions={<><Button variant="primary" icon={RotateCw} onClick={reload}>Reload</Button><Button onClick={() => { window.location.hash = "#/login"; reload(); }}>Go to sign in</Button></>}
            details={diagnostics(error)} />
        )}
      </div>
    </main>
  );
}
