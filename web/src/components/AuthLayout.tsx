import { useId, type CSSProperties, type ReactNode } from "react";
import { type LucideIcon } from "lucide-react";
import { Field, Input } from "./ui/Form";
import { cx } from "../utils/cx";
import { DEFAULT_BRANDING, useBranding } from "../utils/branding";
import { BrandMark } from "./BrandMark";
import { PageHelp } from "./PageHelp";

/** Accent text link used on the sign-in and account-setup screens (Back to sign in, Forgot password?). */
export const AUTH_LINK = "inline-flex items-center gap-1.5 text-[11px] font-semibold text-accent-cyan hover:underline";

/**
 * Frame for the signed-out screens (sign-in, password reset, registration): a widescreen two-panel card with the
 * brand and `children` on the left and the restricted-system notice over a decorative backdrop on the right.
 * The form panel scrolls on its own when its content is taller than the card.
 */
export function AuthLayout({ children }: { children: ReactNode }) {
  const branding = useBranding().data ?? DEFAULT_BRANDING;
  return (
    <main className="grid min-h-dvh place-items-center bg-canvas px-4 py-6 font-sans text-fg antialiased sm:px-8 lg:px-12 lg:py-10"
      style={{ "--brand-primary": branding.primary_color, "--brand-accent": branding.accent_color } as CSSProperties}>
      <div className="grid w-full max-w-[1420px] animate-page-in overflow-hidden border border-line bg-card lg:h-[min(760px,calc(100dvh-80px))] lg:grid-cols-[minmax(440px,.8fr)_minmax(0,1.2fr)] 3xl:max-w-[1640px] 3xl:grid-cols-[minmax(480px,.75fr)_minmax(0,1.4fr)] 4xl:h-[min(900px,calc(100dvh-80px))] 4xl:max-w-[1920px] 4xl:grid-cols-[minmax(520px,.7fr)_minmax(0,1.5fr)]">
        {/* Form panel: first on desktop; below the notice on phones so the notice is read before signing in. */}
        <section className="order-2 flex flex-col justify-center-safe p-6 sm:p-10 lg:order-1 lg:overflow-y-auto lg:px-12 xl:px-16">
          <div className="mb-10 flex items-center gap-3">
            <div className="flex min-w-0 flex-1 items-center gap-3">
              <span className="grid size-10 shrink-0 place-items-center overflow-hidden border"
                style={{ borderColor: `${branding.accent_color}80`, backgroundColor: branding.primary_color, color: "#ffffff" }}>
                <BrandMark branding={branding} variant="favicon" className="size-5 max-h-8 max-w-8 object-contain" />
              </span>
              <span className="min-w-0 leading-tight">
                <strong className="block truncate text-xs tracking-[.05em]">{branding.organization_name}</strong>
                <span className="block truncate text-[10px] tracking-[.08em] text-fg-muted">{branding.application_name}</span>
              </span>
            </div>
            <PageHelp />
          </div>
          {children}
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

/** Page heading for a signed-out screen. */
export function AuthHeading({ title, description }: { title: string; description?: ReactNode }) {
  return (
    <div className="mb-8">
      <h1 className="text-[25px] font-semibold tracking-[-.01em]">{title}</h1>
      {description && <p className="mt-2 text-xs leading-5 text-fg-secondary">{description}</p>}
    </div>
  );
}

const MESSAGE_TONES = {
  success: "border-accent-green/40 text-accent-green",
  danger: "border-accent-red/40 text-accent-red",
  info: "border-accent-cyan/40 text-accent-cyan",
};

/**
 * Outcome screen in the form panel (request sent, password changed, link invalid): icon, heading, message, optional
 * body between rules, and the next step. Errors are announced as alerts, other outcomes as status.
 */
export function AuthMessage({ icon: Icon, tone, title, description, children, action }: {
  icon: LucideIcon;
  tone: keyof typeof MESSAGE_TONES;
  title: string;
  description: ReactNode;
  children?: ReactNode;
  action: ReactNode;
}) {
  return (
    <div role={tone === "danger" ? "alert" : "status"} className="animate-fade-in">
      <span className={cx("mb-5 grid size-10 place-items-center border", MESSAGE_TONES[tone])}>
        <Icon className="size-5" strokeWidth={1.7} aria-hidden />
      </span>
      <h1 className="text-[25px] font-semibold tracking-[-.01em]">{title}</h1>
      <p className="mt-2 text-xs leading-5 text-fg-secondary">{description}</p>
      {children && <div className="mt-6 border-y border-line py-5 text-xs leading-5 text-fg-secondary">{children}</div>}
      <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-3">{action}</div>
    </div>
  );
}

/** Minimum password length enforced by the API. */
export const MIN_PASSWORD = 12;

/**
 * New password and confirmation, side by side from `sm`. Length and mismatch errors appear under the fields as the
 * user types; the form should stay disabled until `password.length >= MIN_PASSWORD && password === confirm`.
 * `username` adds a hidden field so password managers save the new password under the right account.
 */
export function NewPasswordFields({ password, confirm, onPassword, onConfirm, username, label = "Password" }: {
  password: string;
  confirm: string;
  onPassword: (value: string) => void;
  onConfirm: (value: string) => void;
  username?: string;
  label?: string;
}) {
  const tooShort = password.length > 0 && password.length < MIN_PASSWORD;
  const mismatch = confirm.length > 0 && confirm !== password;
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      {username !== undefined && <input type="text" name="username" autoComplete="username" value={username} readOnly hidden />}
      <Field label={label} required hint={`At least ${MIN_PASSWORD} characters`} error={tooShort ? `Use at least ${MIN_PASSWORD} characters (${password.length} so far).` : undefined}>
        <Input type="password" value={password} onChange={e => onPassword(e.target.value)} autoComplete="new-password" minLength={MIN_PASSWORD} autoFocus required className="h-11" />
      </Field>
      <Field label="Confirm password" required error={mismatch ? "Passwords do not match." : undefined}>
        <Input type="password" value={confirm} onChange={e => onConfirm(e.target.value)} autoComplete="new-password" required className="h-11" />
      </Field>
    </div>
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
