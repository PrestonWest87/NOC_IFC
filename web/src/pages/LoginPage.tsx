import { useEffect, useId, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import axios from "axios";
import { LogIn, Map as MapIcon } from "lucide-react";
import { useAuth } from "../utils/AuthContext";
import { PAGE_ROUTE_MAP } from "../utils/routeConfig";
import { getApiErrorMessage } from "../utils/api";
import { Button } from "../components/ui/Button";
import { Field, Input } from "../components/ui/Form";
import { Notice } from "../components/ui/Badge";

/** Authenticate the operator and route to the first workspace allowed by their page grants. */
export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    document.title = "Sign in · NOC Intelligence Fusion Center";
  }, []);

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
              <Link to="/forgot-password" className="text-[11px] font-semibold text-accent-cyan hover:underline">Forgot password?</Link>
            </div>
            <Button type="submit" variant="primary" icon={LogIn} loading={loading} className="mt-2 h-11 w-full">
              {loading ? "Signing in..." : "Sign in"}
            </Button>
          </form>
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
