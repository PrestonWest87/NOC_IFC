import { useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import { Check, Eye, EyeOff, KeyRound, Mail, Palette, Save, Send, UserRound } from "lucide-react";
import { PageShell } from "../components/ui/PageShell";
import { SectionHeader, SectionLayout, type SectionGroup } from "../components/ui/SectionNav";
import { Button } from "../components/ui/Button";
import { Field, Input, Select } from "../components/ui/Form";
import { Badge, Notice } from "../components/ui/Badge";
import { SegmentedControl } from "../components/ui/Data";
import type { Tone } from "../components/ui/tones";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth, type User } from "../utils/AuthContext";
import api, { getApiErrorMessage } from "../utils/api";
import { toast } from "../utils/toast";
import { formatInChicago } from "../utils/timezone";
import { isAdministrator } from "../utils/permissions";
import { selectTheme, THEMES, useThemeStore } from "../utils/theme";
import { cx } from "../utils/cx";

type SectionId = "profile" | "password" | "recovery" | "appearance";

const SHIFTS = ["No Shift", "Morning", "Afternoon"];
const MIN_PASSWORD_LENGTH = 12;
const DATE_TIME: Intl.DateTimeFormatOptions = {
  month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "America/Chicago", timeZoneName: "short",
};

/** Profile fields the server overwrites together on every `/auth/update-profile` call. */
function profileFields(user: User | null) {
  return {
    full_name: user?.full_name ?? "",
    job_title: user?.job_title ?? "",
    contact_info: user?.contact_info ?? "",
    default_shift: user?.default_shift || "No Shift",
  };
}

const RECOVERY_STATUS: Record<string, { label: string; tone: Tone }> = {
  verified: { label: "Recovery email verified", tone: "success" },
  pending_approval: { label: "Awaiting approval", tone: "warning" },
  pending_verification: { label: "Awaiting verification", tone: "warning" },
  unverified: { label: "Not verified", tone: "danger" },
  missing: { label: "No recovery email", tone: "danger" },
};

/** Personal account settings: profile, password, recovery email, and appearance. Open to every signed-in user. */
export function AccountSettingsPage() {
  const { user, refreshUser } = useAuth();
  const isIndividual = user?.account_type !== "display";

  const groups: SectionGroup<SectionId>[] = [
    { label: "Account", sections: [{ id: "profile", label: "Profile", icon: UserRound }] },
    {
      label: "Security",
      sections: [
        { id: "password", label: "Password", icon: KeyRound },
        ...(isIndividual ? [{ id: "recovery" as const, label: "Recovery email", icon: Mail }] : []),
      ],
    },
    { label: "Preferences", sections: [{ id: "appearance", label: "Appearance", icon: Palette }] },
  ];
  const [section, setSection] = useTabParam(groups.flatMap(group => group.sections));

  return (
    <PageShell title="Account settings">
      <SectionLayout label="Account settings sections" groups={groups} active={section} onChange={setSection}>
        <div className="max-w-[1050px]">
          {section === "profile" && <ProfileSection user={user} onSaved={refreshUser} />}
          {section === "password" && <PasswordSection user={user} />}
          {section === "recovery" && <RecoverySection user={user} onChanged={refreshUser} />}
          {section === "appearance" && <AppearanceSection signedIn={Boolean(user)} />}
          {section === "appearance" && user && <ClockFormatSection user={user} onSaved={refreshUser} />}
        </div>
      </SectionLayout>
    </PageShell>
  );
}

function ProfileSection({ user, onSaved }: { user: User | null; onSaved: () => Promise<void> }) {
  const [form, setForm] = useState(() => profileFields(user));
  const saved = profileFields(user);
  const dirty = (Object.keys(form) as (keyof typeof form)[]).some(key => form[key].trim() !== saved[key]);
  const update = (key: keyof typeof form) => (value: string) => setForm(previous => ({ ...previous, [key]: value }));

  const save = useMutation({
    mutationFn: () => api.post("/auth/update-profile", { ...form, old_password: "", new_password: "" }),
    onSuccess: async () => {
      await onSaved();
      toast({ tone: "success", title: "Profile saved" });
    },
    onError: error => toast({ tone: "danger", title: "Profile not saved", message: getApiErrorMessage(error, "Your profile could not be saved.") }),
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    save.mutate();
  };

  return (
    <form onSubmit={submit}>
      <SectionHeader
        title="Profile"
        description="How you appear in shift logs, reports, and outgoing operational email."
        status={<Badge tone={user?.account_type === "display" ? "info" : "neutral"}>{user?.account_type === "display" ? "Display account" : "Individual account"}</Badge>}
      />
      <div className="grid gap-x-5 gap-y-4 py-5 md:grid-cols-2">
        <Field label="Display name"><Input value={form.full_name} onChange={e => update("full_name")(e.target.value)} autoComplete="name" maxLength={200} /></Field>
        <Field label="Job title"><Input value={form.job_title} onChange={e => update("job_title")(e.target.value)} placeholder="Network Operations Analyst" maxLength={200} /></Field>
        <Field label="Contact info" hint="NOC desk, phone, or email shown with your entries."><Input value={form.contact_info} onChange={e => update("contact_info")(e.target.value)} maxLength={200} /></Field>
        <Field label="Default shift" hint="Pre-selected when you add shift log entries.">
          <Select value={form.default_shift} onChange={e => update("default_shift")(e.target.value)}>
            {SHIFTS.map(shift => <option key={shift} value={shift}>{shift}</option>)}
          </Select>
        </Field>
        <Field label="Username"><Input value={user?.username ?? ""} readOnly disabled /></Field>
        <Field label="Role" hint={isAdministrator(user) ? "Administrator" : "Assigned by a user administrator."}><Input value={user?.role ?? ""} readOnly disabled /></Field>
      </div>

      <div className="flex flex-col gap-1 border-y border-line py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="text-xs font-semibold text-fg">Sign-in activity</p>
          <p className="mt-1 text-[11px] text-fg-muted">
            Last sign-in {formatInChicago(user?.last_login_at, DATE_TIME, "not recorded")} · Last activity {formatInChicago(user?.last_activity_at, DATE_TIME, "not recorded")}
          </p>
        </div>
        <Badge tone={user?.is_active === false ? "danger" : "success"}>{user?.is_active === false ? "Disabled" : "Active"}</Badge>
      </div>

      <div className="mt-5 flex flex-wrap items-center gap-3">
        <Button type="submit" variant="primary" icon={Save} loading={save.isPending} disabled={!dirty}>Save changes</Button>
      </div>
    </form>
  );
}

function PasswordSection({ user }: { user: User | null }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [visible, setVisible] = useState(false);

  const tooShort = next.length > 0 && Array.from(next).length < MIN_PASSWORD_LENGTH;
  const mismatch = confirm.length > 0 && confirm !== next;
  const ready = current.length > 0 && Array.from(next).length >= MIN_PASSWORD_LENGTH && confirm === next;

  const change = useMutation({
    // The endpoint also overwrites profile fields, so resend the saved values unchanged.
    mutationFn: () => api.post("/auth/update-profile", { ...profileFields(user), old_password: current, new_password: next }),
    onSuccess: () => {
      setCurrent(""); setNext(""); setConfirm("");
      toast({ tone: "success", title: "Password changed" });
    },
    onError: error => toast({ tone: "danger", title: "Password not changed", message: getApiErrorMessage(error, "Your password could not be changed.") }),
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (ready) change.mutate();
  };

  const type = visible ? "text" : "password";
  return (
    <form onSubmit={submit}>
      <SectionHeader title="Password" description={`Use at least ${MIN_PASSWORD_LENGTH} characters. You need your current password to set a new one.`} />
      {/* Lets password managers associate the new password with this account. */}
      <input type="text" name="username" value={user?.username ?? ""} autoComplete="username" readOnly hidden />
      <div className="grid max-w-md gap-4 py-5">
        <Field label="Current password">
          <Input type={type} value={current} onChange={e => setCurrent(e.target.value)} autoComplete="current-password" required />
        </Field>
        <Field label="New password" error={tooShort ? `Use at least ${MIN_PASSWORD_LENGTH} characters.` : undefined}>
          <Input type={type} value={next} onChange={e => setNext(e.target.value)} autoComplete="new-password" required />
        </Field>
        <Field label="Confirm new password" error={mismatch ? "Passwords do not match." : undefined}>
          <Input type={type} value={confirm} onChange={e => setConfirm(e.target.value)} autoComplete="new-password" required />
        </Field>
        <Button variant="ghost" size="sm" icon={visible ? EyeOff : Eye} onClick={() => setVisible(v => !v)} className="justify-self-start" aria-pressed={visible}>
          {visible ? "Hide passwords" : "Show passwords"}
        </Button>
      </div>
      <div className="flex flex-wrap items-center gap-3 border-t border-line pt-5">
        <Button type="submit" variant="primary" icon={KeyRound} loading={change.isPending} disabled={!ready}>Change password</Button>
      </div>
    </form>
  );
}

function RecoverySection({ user, onChanged }: { user: User | null; onChanged: () => Promise<void> }) {
  const [email, setEmail] = useState(user?.email ?? "");
  const statusKey = String(user?.recovery_email_status || (user?.email ? "unverified" : "missing"));
  const status = RECOVERY_STATUS[statusKey];

  const request = useMutation({
    mutationFn: () => api.post("/auth/request-recovery-email", { email: email.trim() }),
    onSuccess: async response => {
      await onChanged();
      toast({ tone: "success", title: "Request submitted", message: response.data?.message || "Your request is awaiting administrator approval." });
    },
    onError: error => toast({ tone: "danger", title: "Request not submitted", message: getApiErrorMessage(error, "The recovery-email request could not be submitted.") }),
  });
  const resend = useMutation({
    mutationFn: () => api.post("/auth/resend-recovery-email-verification"),
    onSuccess: response => toast({ tone: "success", title: "Verification link sent", message: response.data?.message }),
    onError: error => toast({ tone: "danger", title: "Link not sent", message: getApiErrorMessage(error, "The verification email could not be resent.") }),
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    request.mutate();
  };

  return (
    <form onSubmit={submit}>
      <SectionHeader
        title="Recovery email"
        description="Used to send a password-reset link if you forget your password. A user administrator approves each change, then you verify the mailbox."
        status={status && <Badge tone={status.tone}>{status.label}</Badge>}
      />
      <div className="grid gap-4 py-5">
        {statusKey === "pending_approval" && (
          <Notice tone="warning">
            Your request for <strong>{user?.pending_email || "a new address"}</strong> is awaiting user-administrator approval.
            {isAdministrator(user) && <> Another verified user administrator must approve it. For a single-administrator setup, set <code className="font-mono">DEFAULT_ADMIN_EMAIL</code> to this address and restart the API or worker.</>}
          </Notice>
        )}
        {statusKey === "pending_verification" && (
          <Notice tone="warning">
            Approved. Check <strong>{user?.pending_email || "the new address"}</strong> for a verification link.
            <Button size="sm" variant="ghost" icon={Send} loading={resend.isPending} onClick={() => resend.mutate()} className="ml-2">Resend link</Button>
          </Notice>
        )}

        <div className="flex max-w-xl flex-col gap-3 sm:flex-row sm:items-end">
          <Field label="Email address" className="flex-1">
            <Input type="email" value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" maxLength={254} autoComplete="email" required />
          </Field>
          <Button type="submit" variant="primary" icon={Mail} loading={request.isPending} disabled={!email.trim()}>Request approval</Button>
        </div>
      </div>
    </form>
  );
}

function AppearanceSection({ signedIn }: { signedIn: boolean }) {
  const current = useThemeStore(state => state.theme);
  return (
    <div>
      <SectionHeader title="Appearance" description="Themes change colors only. Your choice is saved to your account and follows you to other devices." />
      <div role="radiogroup" aria-label="Theme" className="grid grid-cols-2 gap-3 py-5 sm:grid-cols-3 xl:grid-cols-4 3xl:grid-cols-5">
        {THEMES.map(theme => {
          const selected = theme.id === current;
          return (
            <button
              key={theme.id}
              type="button"
              role="radio"
              aria-checked={selected}
              onClick={() => selectTheme(theme.id, signedIn)}
              className={cx(
                "group overflow-hidden rounded-md border text-left transition-[border-color,box-shadow] duration-150",
                selected ? "border-accent-cyan ring-2 ring-accent-cyan/30" : "border-line hover:border-fg-muted",
              )}
            >
              {/* The preview carries the theme's own variables, so it shows that theme's colors. */}
              <span data-theme={theme.id} className="block bg-canvas p-2.5" aria-hidden>
                <span className="flex gap-1.5">
                  <span className="h-10 w-3 rounded-[2px] bg-surface" />
                  <span className="flex-1 space-y-1.5 rounded-[2px] border border-line bg-card p-1.5">
                    <span className="block h-1.5 w-2/3 rounded-full bg-fg" />
                    <span className="block h-1.5 w-1/2 rounded-full bg-fg-muted" />
                    <span className="flex gap-1">
                      <span className="size-1.5 rounded-full bg-accent-cyan" />
                      <span className="size-1.5 rounded-full bg-accent-yellow" />
                      <span className="size-1.5 rounded-full bg-accent-red" />
                    </span>
                  </span>
                </span>
              </span>
              <span className="flex items-center justify-between gap-2 border-t border-line bg-card px-2.5 py-2 text-xs text-fg">
                <span className="truncate">{theme.label}</span>
                {selected && <Check className="size-3.5 shrink-0 text-accent-cyan" aria-hidden />}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

const CLOCK_FORMATS = [{ id: "12h", label: "12-hour" }, { id: "24h", label: "24-hour" }] as const;

/** Starting format for the status-bar clock; selecting the clock still switches it for the session. */
function ClockFormatSection({ user, onSaved }: { user: User; onSaved: () => Promise<void> }) {
  const save = useMutation({
    mutationFn: (clock24h: boolean) => api.post("/auth/update-clock-format", { clock_24h: clock24h }),
    onSuccess: () => onSaved(),
    onError: error => toast({ tone: "danger", title: "Clock format not saved", message: getApiErrorMessage(error, "Your clock format could not be saved.") }),
  });
  return (
    <div className="mt-6">
      <SectionHeader title="Clock format" description="How the status-bar clock shows Central, Eastern, and UTC time when you sign in. Select the clock to switch formats for the current session." />
      <div className="py-4">
        <SegmentedControl label="Clock format" options={CLOCK_FORMATS} value={user.clock_24h ? "24h" : "12h"}
          onChange={id => save.mutate(id === "24h")} />
      </div>
    </div>
  );
}
