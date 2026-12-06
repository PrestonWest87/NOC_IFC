import { useEffect, useId, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import axios from "axios";
import { ArrowLeft, KeyRound, LogIn, MailCheck, Map as MapIcon } from "lucide-react";
import { useAuth } from "../utils/AuthContext";
import { PAGE_ROUTE_MAP } from "../utils/routeConfig";
import api, { getApiErrorMessage } from "../utils/api";
import { Button } from "../components/ui/Button";
import { Field, Input } from "../components/ui/Form";
import { Notice } from "../components/ui/Badge";

/**
 * Sign-in screen. `/login` shows the sign-in form; `/forgot-password` swaps the same panel to the password-reset
 * request, carrying over the username typed so far. After sign-in, routes to the first workspace the user may open.
 */
export function LoginPage() {
  const { pathname, state } = useLocation();
  const resetMode = pathname === "/forgot-password";
  const [username, setUsername] = useState("");

  useEffect(() => {
    document.title = resetMode ? "IFC · Reset password" : "IFC · Sign in";
  }, [resetMode]);

  return (
    <main className="grid min-h-dvh place-items-center bg-canvas px-4 py-6 font-sans text-fg antialiased sm:px-8 lg:px-12 lg:py-10">
      <div className="grid w-full max-w-[1420px] animate-page-in overflow-hidden border border-line bg-card lg:h-[min(760px,calc(100dvh-80px))] lg:grid-cols-[minmax(440px,.8fr)_minmax(0,1.2fr)] 3xl:max-w-[1640px] 3xl:grid-cols-[minmax(480px,.75fr)_minmax(0,1.4fr)] 4xl:h-[min(900px,calc(100dvh-80px))] 4xl:max-w-[1920px] 4xl:grid-cols-[minmax(520px,.7fr)_minmax(0,1.5fr)]">
        {/* Form panel: first on desktop; below the notice on phones so the notice is read before signing in. */}
        <section className="order-2 flex flex-col justify-center p-6 sm:p-10 lg:order-1 lg:px-12 xl:px-16">
          <div className="mb-10 flex items-center gap-3">
            <span className="grid size-10 shrink-0 place-items-center border border-accent-cyan/40 text-accent-cyan">
              <MapIcon className="size-5" strokeWidth={1.7} aria-hidden />
            </span>
            <span className="leading-tight">
              <strong className="block text-xs tracking-[.1em]">NOC INTELLIGENCE</strong>
              <span className="text-[10px] tracking-[.13em] text-fg-muted">FUSION CENTER</span>
            </span>
          </div>

          <div key={pathname} className="animate-fade-in">
            {resetMode
              ? <ResetRequest initialIdentifier={(state as { identifier?: string } | null)?.identifier ?? ""} />
              : <SignIn username={username} setUsername={setUsername} />}
          </div>
        </section>

        {/* Notice panel: the restricted-system notice centered over a minimal analytics backdrop. */}
        <section className="relative order-1 grid place-items-center overflow-hidden border-b border-line bg-canvas px-6 py-10 sm:px-10 lg:order-2 lg:border-b-0 lg:border-l lg:py-14">
          <AnalyticsBackdrop />
          {/* Wording is fixed by policy; change the text only with approval. */}
          <section role="note" aria-label="Restricted system notice" className="relative max-w-[640px] border border-l-[3px] border-line border-l-accent-yellow bg-card/85 px-5 py-4 shadow-lg backdrop-blur-sm sm:px-7 sm:py-6 4xl:max-w-[760px] 4xl:px-9 4xl:py-8">
            <div className="text-xs font-bold tracking-[.06em] text-accent-yellow sm:text-sm 4xl:text-base">
              RESTRICTED SYSTEM — AUTHORIZED USE ONLY
            </div>
            <p className="mt-3 text-[13px] leading-6 text-fg-secondary sm:text-[15px] sm:leading-7 4xl:text-[17px] 4xl:leading-8">
              This system is for authorized users only. Access and activity may be monitored, recorded, and audited. By accessing this system, you consent to such monitoring. Unauthorized use is prohibited and may result in disciplinary action and civil or criminal penalties.
            </p>
          </section>
        </section>
      </div>
    </main>
  );
}

function SignIn({ username, setUsername }: { username: string; setUsername: (value: string) => void }) {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    setLoading(true);
    try {
      const user = await login(username, password);
      const firstAllowed = user.allowed_pages?.[0];
      navigate(firstAllowed ? PAGE_ROUTE_MAP[firstAllowed] || "/" : "/", { replace: true });
    } catch (reason) {
      setError(axios.isAxiosError(reason) && reason.response?.status === 401 ? "Invalid credentials" : getApiErrorMessage(reason, "Unable to sign in."));
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <div className="mb-8">
        <h1 className="text-[25px] font-semibold tracking-[-.01em]">Sign in to your workspace</h1>
        <p className="mt-2 text-xs text-fg-secondary">Use your assigned NOC account credentials.</p>
      </div>

      <form onSubmit={handleSubmit} className="grid gap-4">
        {error && <Notice tone="danger">{error}</Notice>}
        <Field label="Username">
          <Input value={username} onChange={e => setUsername(e.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus required className="h-11" />
        </Field>
        <Field label="Password">
          <Input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required className="h-11" />
        </Field>
        <div className="-mt-1 text-right">
          <Link to="/forgot-password" state={{ identifier: username.trim() }} className="text-[11px] font-semibold text-accent-cyan hover:underline">Forgot password?</Link>
        </div>
        <Button type="submit" variant="primary" icon={LogIn} loading={loading} className="mt-2 h-11 w-full">
          {loading ? "Signing in..." : "Sign in"}
        </Button>
      </form>
    </>
  );
}

const BACK_LINK = "inline-flex items-center gap-1.5 text-[11px] font-semibold text-accent-cyan hover:underline";

/**
 * Administrator-reviewed reset request: `POST /auth/request-password-reset`. The API answers with the same generic
 * message whether or not the account exists, so the confirmation never reveals which usernames are valid.
 */
function ResetRequest({ initialIdentifier }: { initialIdentifier: string }) {
  const [identifier, setIdentifier] = useState(initialIdentifier);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    setLoading(true);
    try {
      const response = await api.post<{ message: string }>("/auth/request-password-reset", { identifier: identifier.trim() });
      setMessage(response.data.message);
    } catch (reason) {
      setError(getApiErrorMessage(reason, "Unable to submit your recovery request."));
    } finally {
      setLoading(false);
    }
  };

  if (message) {
    return (
      <div role="status" className="animate-fade-in">
        <span className="mb-5 grid size-10 place-items-center border border-accent-green/40 text-accent-green">
          <MailCheck className="size-5" strokeWidth={1.7} aria-hidden />
        </span>
        <h1 className="text-[25px] font-semibold tracking-[-.01em]">Request received</h1>
        <p className="mt-2 text-xs leading-5 text-fg-secondary">{message}</p>
        <ol className="mt-6 grid gap-3 border-y border-line py-5 text-xs text-fg-secondary">
          {[
            "A user administrator reviews the request.",
            "If it is approved, a single-use reset link is emailed to your approved recovery address. It expires after 60 minutes.",
            "No recovery email on file, or no link arrives? Contact a user administrator for assisted recovery.",
          ].map((step, index) => (
            <li key={index} className="grid grid-cols-[22px_minmax(0,1fr)] gap-2 leading-5">
              <span className="font-semibold text-fg tabular-nums">{index + 1}.</span>{step}
            </li>
          ))}
        </ol>
        <Link to="/login" replace className={`${BACK_LINK} mt-6`}><ArrowLeft className="size-3.5" aria-hidden />Back to sign in</Link>
      </div>
    );
  }

  return (
    <>
      <Link to="/login" replace className={`${BACK_LINK} mb-6`}><ArrowLeft className="size-3.5" aria-hidden />Back to sign in</Link>
      <div className="mb-8">
        <h1 className="text-[25px] font-semibold tracking-[-.01em]">Reset your password</h1>
        <p className="mt-2 text-xs leading-5 text-fg-secondary">
          Enter your username or approved recovery email. A user administrator reviews every request before a reset link is sent.
        </p>
      </div>

      <form onSubmit={submit} className="grid gap-4">
        {error && <Notice tone="danger">{error}</Notice>}
        <Field label="Username or recovery email">
          <Input value={identifier} onChange={e => setIdentifier(e.target.value)} maxLength={254} autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus required className="h-11" />
        </Field>
        <Button type="submit" variant="primary" icon={KeyRound} loading={loading} disabled={!identifier.trim()} className="mt-2 h-11 w-full">
          {loading ? "Submitting..." : "Request reset"}
        </Button>
        <p className="text-[11px] leading-5 text-fg-muted">Accounts without an approved recovery email, including shared display accounts, are reset by an administrator.</p>
      </form>
    </>
  );
}

const BARS = [38, 52, 44, 66, 58, 74, 62, 88, 70, 96, 82, 104, 92, 118, 100, 126];
const TREND = "M0 640 C120 610 190 650 300 600 S470 520 590 548 S780 430 900 452 S1080 360 1200 330";
const BASELINE = "M0 720 C150 700 260 726 380 690 S600 660 720 672 S960 610 1200 600";

/**
 * Minimal analytics backdrop drawn in theme colors: a dot grid, guide lines, low bar columns, and two trend
 * lines, faded toward the edges. Decorative only (`aria-hidden`); it needs no network request and follows every theme.
 */
function AnalyticsBackdrop() {
  const id = useId().replace(/:/g, "");
  return (
    <svg
      viewBox="0 0 1200 900"
      preserveAspectRatio="xMidYMid slice"
      aria-hidden
      className="pointer-events-none absolute inset-0 size-full [mask-image:radial-gradient(ellipse_at_center,black_35%,transparent_85%)]"
    >
      <defs>
        <pattern id={`${id}-dots`} width="28" height="28" patternUnits="userSpaceOnUse">
          <circle cx="2" cy="2" r="1.2" className="fill-fg-muted" opacity=".35" />
        </pattern>
        <linearGradient id={`${id}-area`} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" stopColor="var(--accent-cyan)" stopOpacity=".16" />
          <stop offset="1" stopColor="var(--accent-cyan)" stopOpacity="0" />
        </linearGradient>
      </defs>
      <rect width="1200" height="900" fill={`url(#${id}-dots)`} />
      {[225, 450, 675].map(y => <line key={y} x1="0" x2="1200" y1={y} y2={y} className="stroke-line" strokeDasharray="2 6" />)}
      <g className="fill-accent-cyan" opacity=".1">
        {BARS.map((height, index) => <rect key={index} x={40 + index * 72} y={900 - height * 1.6} width="34" height={height * 1.6} rx="2" />)}
      </g>
      <path d={`${TREND} L1200 900 L0 900 Z`} fill={`url(#${id}-area)`} />
      <path d={BASELINE} fill="none" className="stroke-accent-blue" strokeWidth="1.5" strokeDasharray="6 8" opacity=".45" />
      <path d={TREND} fill="none" className="stroke-accent-cyan" strokeWidth="2" opacity=".7" />
      <g className="fill-accent-cyan">
        {[[300, 600], [590, 548], [900, 452], [1200, 330]].map(([x, y]) => <circle key={x} cx={x} cy={y} r="4" />)}
      </g>
    </svg>
  );
}
