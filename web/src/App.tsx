import { Component, lazy, Suspense, useEffect, type ErrorInfo, type ReactNode } from "react";
import { HashRouter, Routes, Route, Navigate, Outlet, useLocation } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useAuth } from "./utils/AuthContext";
import { AuthProvider } from "./utils/AuthProvider";
import { Layout } from "./components/Layout";
import { Toaster } from "./components/ui/Toaster";
import { dismissToast, toast } from "./utils/toast";
import { LoginPage } from "./pages/LoginPage";
import { MicrosoftSsoCallbackPage } from "./pages/MicrosoftSsoCallbackPage";
import { RegistrationPage } from "./pages/RegistrationPage";
import { ResetPasswordPage } from "./pages/ResetPasswordPage";
import { VerifyRecoveryEmailPage } from "./pages/VerifyRecoveryEmailPage";
import { AccessDeniedPage, AppCrashScreen, NotFoundPage, PageErrorPage } from "./pages/StatusPages";
import { ACCOUNT_PATH, PAGE_ROUTES, homePath } from "./utils/routeConfig";
import { useAIOpsWebSocket } from "./hooks/useAIOpsWebSocket";
import { useRestoreNotice } from "./hooks/useRestoreNotice";
import { ThemeSync } from "./components/ThemeSync";
import { InteractiveTooltipLayer } from "./components/InteractiveTooltipLayer";
import { canOpenAdmin, hasPagePermission } from "./utils/permissions";
import { useBranding } from "./utils/branding";

/** Protected pages with their lazy components, created once at module load. */
const LAZY_PAGES = PAGE_ROUTES.map(route => ({ ...route, Component: lazy(route.load) }));

/** Component reference at `#/ui-kit`; Vite drops it from production builds. */
const AccountSettingsPage = lazy(() => import("./pages/AccountSettingsPage").then(m => ({ default: m.AccountSettingsPage })));

const UiKitPage = import.meta.env.DEV ? lazy(() => import("./pages/UiKitPage").then(m => ({ default: m.UiKitPage }))) : null;

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      refetchOnWindowFocus: false,
      refetchOnReconnect: true,
      retry: 1,
    },
  },
});

/** Catch render failures and show `fallback` with the error; key it to reset (the in-shell boundary keys on the path). */
class ErrorBoundary extends Component<{ fallback: (error: Error) => ReactNode; children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("NOC render error", error, info.componentStack);
  }

  render() {
    return this.state.error ? this.props.fallback(this.state.error) : this.props.children;
  }
}

/** Thin indeterminate bar along the top of the content region while a page chunk loads. */
function PageLoading() {
  return (
    <div role="status" aria-label="Loading workspace" className="relative h-0.5 overflow-hidden bg-line/40">
      <div className="animate-progress absolute inset-y-0 w-1/3 rounded-full bg-accent-cyan" />
    </div>
  );
}

/** Keep the shell mounted across protected pages; lazy pages load and fail inside the content region. */
function ProtectedLayout() {
  const { user } = useAuth();
  const { pathname } = useLocation();
  if (!user) return <Navigate to="/login" replace />;
  return (
    <Layout>
      <ErrorBoundary key={pathname} fallback={error => <PageErrorPage error={error} />}>
        <Suspense fallback={<PageLoading />}>
          <div className="animate-page-in">
            <Outlet />
          </div>
        </Suspense>
      </ErrorBoundary>
    </Layout>
  );
}

/** Send a signed-in user away from the sign-in, registration, and password-reset pages to their workspace. */
function SignedOutOnly() {
  const { user } = useAuth();
  return user ? <Navigate to={homePath(user)} replace /> : <Outlet />;
}

/** Show the access-denied page for a missing page grant while preserving the session. */
function PageGuard({ page, children }: { page: string; children: ReactNode }) {
  const { user } = useAuth();
  return hasPagePermission(user, page) ? children : <AccessDeniedPage page={page} />;
}

/** Send old `#/settings` links to Admin when the user can open it, otherwise to Account settings. */
function SettingsRedirect() {
  const { user } = useAuth();
  return <Navigate to={canOpenAdmin(user) ? "/admin" : ACCOUNT_PATH} replace />;
}

const RESTORE_TOAST = "restore-maintenance";
/** Routes rendered without the app layout, so without the system marquee. */
const PUBLIC_PATHS = new Set(["/login", "/register", "/forgot-password", "/reset-password", "/verify-email", "/sso/callback"]);

/**
 * Restore warning toast for public routes (login, recovery). Pages inside the app layout show the restore in the
 * system marquee above the status bar instead.
 */
function RestoreMaintenanceNoticeHost() {
  const { pathname } = useLocation();
  const notice = useRestoreNotice();
  const active = Boolean(notice) && PUBLIC_PATHS.has(pathname);
  const detail = notice ? `${notice.message ?? ""}${notice.percent != null ? ` (${notice.percent}%)` : ""}` : "";

  // A persistent toast that cannot be dismissed while the restore runs; it clears itself when the restore ends.
  useEffect(() => {
    if (!active) {
      dismissToast(RESTORE_TOAST);
      return;
    }
    toast({
      key: RESTORE_TOAST,
      tone: "warning",
      title: "Database restoration is underway",
      message: <>The service may be temporarily unavailable. Avoid submitting changes until it completes.{detail && <span className="mt-1 block text-fg">{detail}</span>}</>,
      duration: null,
      dismissible: false,
    });
  }, [active, detail]);

  return null;
}

/** Register public recovery routes and lazy-loaded page-protected workspaces. */
function AppRoutes() {
  return (
    <Routes>
      <Route element={<SignedOutOnly />}>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegistrationPage />} />
        <Route path="/forgot-password" element={<LoginPage />} />
        <Route path="/reset-password" element={<ResetPasswordPage />} />
      </Route>
      <Route path="/sso/callback" element={<MicrosoftSsoCallbackPage />} />
      <Route path="/verify-email" element={<VerifyRecoveryEmailPage />} />
      <Route element={<ProtectedLayout />}>
        {LAZY_PAGES.map(({ path, page, Component }) => (
          <Route key={path} path={path} element={<PageGuard page={page}><Component /></PageGuard>} />
        ))}
        <Route path={ACCOUNT_PATH} element={<AccountSettingsPage />} />
        {/* The former combined Settings & Admin page; personal settings moved to Account settings. */}
        <Route path="/settings" element={<SettingsRedirect />} />
        {UiKitPage && <Route path="/ui-kit" element={<UiKitPage />} />}
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}

/** Mount the AIOps socket hook for the lifetime of the SPA. */
function RealtimeBridge() {
  useAIOpsWebSocket();
  return null;
}

/** Apply administrator-configured branding to the browser's tab icon while retaining static defaults. */
function BrandingFavicon() {
  const favicon = useBranding().data?.favicon_data_url;

  useEffect(() => {
    const links = Array.from(document.querySelectorAll<HTMLLinkElement>('link[rel~="icon"]'));
    for (const link of links) {
      if (link.dataset.defaultHref === undefined) {
        link.dataset.defaultHref = link.getAttribute("href") ?? "";
        link.dataset.defaultType = link.getAttribute("type") ?? "";
        link.dataset.defaultSizes = link.getAttribute("sizes") ?? "";
      }

      if (!favicon) {
        link.setAttribute("href", link.dataset.defaultHref ?? "");
        if (link.dataset.defaultType) link.setAttribute("type", link.dataset.defaultType);
        else link.removeAttribute("type");
        if (link.dataset.defaultSizes) link.setAttribute("sizes", link.dataset.defaultSizes);
        else link.removeAttribute("sizes");
        continue;
      }

      const mime = /^data:([^;,]+);base64,/i.exec(favicon)?.[1];
      link.setAttribute("href", favicon);
      if (mime) link.setAttribute("type", mime);
      else link.removeAttribute("type");
      if (mime === "image/svg+xml") link.setAttribute("sizes", "any");
      else if (link.dataset.defaultSizes) link.setAttribute("sizes", link.dataset.defaultSizes);
      else link.removeAttribute("sizes");
    }
  }, [favicon]);

  return null;
}

/** Compose the router, auth, query, theme, realtime, and error-boundary providers. */
export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrandingFavicon />
      <Toaster />
      <HashRouter>
        <AuthProvider>
          <InteractiveTooltipLayer />
          <ThemeSync />
          <RestoreMaintenanceNoticeHost />
          <RealtimeBridge />
          <ErrorBoundary fallback={error => <AppCrashScreen error={error} />}><AppRoutes /></ErrorBoundary>
        </AuthProvider>
      </HashRouter>
    </QueryClientProvider>
  );
}
