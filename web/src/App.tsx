import { Component, lazy, Suspense, useEffect, useState, type ErrorInfo, type ReactNode } from "react";
import { HashRouter, Routes, Route, Navigate, Outlet, useLocation } from "react-router-dom";
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "./utils/AuthContext";
import { AuthProvider } from "./utils/AuthProvider";
import api from "./utils/api";
import { Layout } from "./components/Layout";
import { PageShell } from "./components/ui/PageShell";
import { Button } from "./components/ui/Button";
import { RotateCw } from "lucide-react";
import { LoginPage } from "./pages/LoginPage";
import { RegistrationPage } from "./pages/RegistrationPage";
import { ForgotPasswordPage } from "./pages/ForgotPasswordPage";
import { ResetPasswordPage } from "./pages/ResetPasswordPage";
import { VerifyRecoveryEmailPage } from "./pages/VerifyRecoveryEmailPage";
import { ACCOUNT_PATH, PAGE_ROUTES } from "./utils/routeConfig";
import { useAIOpsWebSocket } from "./hooks/useAIOpsWebSocket";
import { ThemeSync } from "./components/ThemeSync";
import { canOpenAdmin, hasPagePermission } from "./utils/permissions";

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

/** Catch render failures at the page boundary and offer a full-workspace reload. */
class PageErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("NOC page render error", error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      return (
        <PageShell eyebrow="Workspace error" title="This page failed to load" description={this.state.error.message}
          actions={<Button icon={RotateCw} onClick={() => window.location.reload()}>Reload page</Button>} />
      );
    }
    return this.props.children;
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
      <PageErrorBoundary key={pathname}>
        <Suspense fallback={<PageLoading />}>
          <div className="animate-page-in">
            <Outlet />
          </div>
        </Suspense>
      </PageErrorBoundary>
    </Layout>
  );
}

/** Show an access-denied notice for a missing page grant while preserving the session. */
function PageGuard({ page, children }: { page: string; children: ReactNode }) {
  const { user } = useAuth();
  if (hasPagePermission(user, page)) return children;
  return (
    <div role="alert">
      <PageShell eyebrow="Access denied" title={page}
        description={<>Your role does not include the <strong className="text-fg">{page}</strong> page. Contact an administrator to request access. Your session is still active.</>} />
    </div>
  );
}

/** Send old `#/settings` links to Admin when the user can open it, otherwise to Account settings. */
function SettingsRedirect() {
  const { user } = useAuth();
  return <Navigate to={canOpenAdmin(user) ? "/admin" : ACCOUNT_PATH} replace />;
}

/** Present structured 403 permission feedback without clearing authentication state. */
function PermissionNoticeHost() {
  const [message, setMessage] = useState("");
  useEffect(() => {
    const show = (event: Event) => {
      const detail = (event as CustomEvent).detail;
      setMessage(typeof detail === "string" ? detail : detail?.message || "You do not have permission to perform this action.");
    };
    window.addEventListener("noc:permission-denied", show);
    return () => window.removeEventListener("noc:permission-denied", show);
  }, []);
  if (!message) return null;
  return (
    <div role="alert" aria-live="assertive" style={{ position: "fixed", right: 16, top: 16, zIndex: 4000, maxWidth: 440, padding: "0.9rem 1rem", border: "1px solid var(--accent-orange)", borderRadius: "var(--radius-md)", background: "var(--bg-card)", color: "var(--text-primary)", boxShadow: "var(--shadow-lg)" }}>
      <div style={{ display: "flex", alignItems: "flex-start", gap: "0.75rem" }}>
        <span>{message}</span>
        <button type="button" onClick={() => setMessage("")} aria-label="Dismiss permission message" style={{ background: "none", border: 0, color: "inherit", cursor: "pointer", fontSize: "1.1rem" }}>×</button>
      </div>
    </div>
  );
}

interface RestoreNotice {
  active: boolean;
  state?: string;
  message?: string;
  percent?: number | null;
}

const RESTORE_NOTICE_KEY = "noc_restore_notice";

/**
 * Show a restore warning across all routes, including login, and retain it through brief API downtime.
 * Status is checked on load, on window focus, and when any API call returns `restore_in_progress`;
 * it polls only while a restore is active, so idle tabs do not query restore status.
 */
function RestoreMaintenanceNoticeHost() {
  const queryClient = useQueryClient();
  // Last active notice saved by an earlier page load, shown until the first status response arrives.
  const [stored] = useState<RestoreNotice | null>(() => {
    try { return JSON.parse(localStorage.getItem(RESTORE_NOTICE_KEY) || "null"); }
    catch { return null; }
  });
  const { data } = useQuery<RestoreNotice>({
    queryKey: ["restore-maintenance-notice"],
    queryFn: () => api.get("/restore-status/active").then(response => response.data),
    refetchInterval: query => (query.state.data?.active || (!query.state.data && stored?.active) ? 1500 : false),
    refetchIntervalInBackground: true,
    refetchOnWindowFocus: true,
  });

  useEffect(() => {
    const check = () => queryClient.invalidateQueries({ queryKey: ["restore-maintenance-notice"] });
    window.addEventListener("noc:restore-in-progress", check);
    return () => window.removeEventListener("noc:restore-in-progress", check);
  }, [queryClient]);

  // React Query keeps the last successful response while the API is down, so `data` covers brief outages.
  useEffect(() => {
    if (!data) return;
    if (data.active) localStorage.setItem(RESTORE_NOTICE_KEY, JSON.stringify(data));
    else localStorage.removeItem(RESTORE_NOTICE_KEY);
  }, [data]);

  const notice = data ? (data.active ? data : null) : stored?.active ? stored : null;
  if (!notice) return null;
  return (
    <div role="alert" aria-live="assertive" style={{
      position: "fixed", top: 0, left: 0, right: 0, zIndex: 5000,
      padding: "0.7rem 1rem", background: "var(--bg-card)",
      borderBottom: "2px solid var(--accent-orange)", color: "var(--text-primary)",
      boxShadow: "var(--shadow-lg)", fontSize: "0.84rem", textAlign: "center",
    }}>
      <strong>Database restoration is underway.</strong>{" "}
      The service may be temporarily unavailable. Avoid submitting changes until it completes.{" "}
      {notice.message}{notice.percent != null ? ` (${notice.percent}%)` : ""}
    </div>
  );
}

/** Register public recovery routes and lazy-loaded page-protected workspaces. */
function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegistrationPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route path="/reset-password" element={<ResetPasswordPage />} />
      <Route path="/verify-email" element={<VerifyRecoveryEmailPage />} />
      <Route element={<ProtectedLayout />}>
        {LAZY_PAGES.map(({ path, page, Component }) => (
          <Route key={path} path={path} element={<PageGuard page={page}><Component /></PageGuard>} />
        ))}
        <Route path={ACCOUNT_PATH} element={<AccountSettingsPage />} />
        {/* The former combined Settings & Admin page; personal settings moved to Account settings. */}
        <Route path="/settings" element={<SettingsRedirect />} />
        {UiKitPage && <Route path="/ui-kit" element={<UiKitPage />} />}
      </Route>
    </Routes>
  );
}

/** Mount the AIOps socket hook for the lifetime of the SPA. */
function RealtimeBridge() {
  useAIOpsWebSocket();
  return null;
}

/** Compose the router, auth, query, theme, realtime, and error-boundary providers. */
export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <RestoreMaintenanceNoticeHost />
      <HashRouter>
        <AuthProvider>
          <PermissionNoticeHost />
          <ThemeSync />
          <RealtimeBridge />
          <PageErrorBoundary><AppRoutes /></PageErrorBoundary>
        </AuthProvider>
      </HashRouter>
    </QueryClientProvider>
  );
}
