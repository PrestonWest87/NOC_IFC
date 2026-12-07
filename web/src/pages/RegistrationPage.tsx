import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Link2Off, UserPlus } from "lucide-react";
import api, { getApiErrorMessage } from "../utils/api";
import { homePath } from "../utils/routeConfig";
import { selectTheme, THEMES, useThemeStore } from "../utils/theme";
import { formatInChicago } from "../utils/timezone";
import { AuthHeading, AuthLayout, AuthMessage, AUTH_LINK, MIN_PASSWORD, NewPasswordFields } from "../components/AuthLayout";
import { Button } from "../components/ui/Button";
import { Notice } from "../components/ui/Badge";
import { Skeleton } from "../components/ui/Data";
import { Field, Input, Select } from "../components/ui/Form";

type Invite = { username: string; role: string; email: string; expires_at: string };

const SHIFTS = ["No Shift", "Morning", "Afternoon", "Evening"];

/** Validate an invitation token, collect the new account's password and profile, and complete registration. */
export function RegistrationPage() {
  const [params] = useSearchParams();
  const token = params.get("token") ?? "";

  useEffect(() => {
    document.title = "IFC · Set up your account";
  }, []);

  const invite = useQuery({
    queryKey: ["registration-invite", token],
    queryFn: () => api.get<Invite>("/auth/register/validate", { params: { token } }).then(r => r.data),
    enabled: Boolean(token),
    retry: false,
    staleTime: Infinity,
  });

  return (
    <AuthLayout>
      <div className="animate-fade-in">
        {!token ? <InvalidInvite message="This registration link is missing its invitation token." />
          : invite.isLoading ? <div className="grid gap-4" aria-label="Checking invitation"><Skeleton className="h-8 w-3/4" /><Skeleton className="h-20" /><Skeleton className="h-44" /></div>
          : invite.isError ? <InvalidInvite message={getApiErrorMessage(invite.error, "This registration link is invalid or expired.")} />
          : <RegistrationForm token={token} invite={invite.data!} />}
      </div>
    </AuthLayout>
  );
}

function InvalidInvite({ message }: { message: string }) {
  return (
    <AuthMessage icon={Link2Off} tone="danger" title="This invitation can't be used" description={message}
      action={<Link to="/login" className={AUTH_LINK}><ArrowLeft className="size-3.5" aria-hidden />Go to sign in</Link>}>
      Invitation links work once and expire. Ask the administrator who invited you to send a new one. If you already set up your account, sign in instead.
    </AuthMessage>
  );
}

function RegistrationForm({ token, invite }: { token: string; invite: Invite }) {
  const navigate = useNavigate();
  const theme = useThemeStore(state => state.theme);
  const [form, setForm] = useState({ password: "", confirm: "", full_name: "", job_title: "", contact_info: "", default_shift: "No Shift" });
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const set = (key: keyof typeof form) => (value: string) => setForm(current => ({ ...current, [key]: value }));

  const valid = form.password.length >= MIN_PASSWORD && form.password === form.confirm;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!valid) return;
    setError("");
    setLoading(true);
    try {
      const { password, full_name, job_title, contact_info, default_shift } = form;
      const response = await api.post("/auth/register", { token, password, full_name, job_title, contact_info, default_shift, theme });
      sessionStorage.setItem("noc_token", response.data.token);
      sessionStorage.setItem("noc_user", JSON.stringify(response.data.user));
      navigate(homePath(response.data.user), { replace: true });
      // Reload so the auth provider picks up the new session from sessionStorage.
      window.location.reload();
    } catch (reason) {
      setError(getApiErrorMessage(reason, "Registration failed. Ask your administrator for a new invitation link."));
      setLoading(false);
    }
  };

  return (
    <>
      <AuthHeading title="Set up your account" description="Choose a password and complete your profile to finish your invitation." />

      <dl className="mb-6 grid grid-cols-2 gap-x-6 gap-y-3 border-y border-line py-4 text-xs sm:grid-cols-3">
        {[["Username", invite.username], ["Role", invite.role], ["Email", invite.email]].map(([label, value]) => (
          <div key={label} className="min-w-0">
            <dt className="text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">{label}</dt>
            <dd className="mt-1 truncate font-medium text-fg" title={value}>{value}</dd>
          </div>
        ))}
        <p className="col-span-full text-[11px] text-fg-muted">Invitation expires {formatInChicago(invite.expires_at)} CT</p>
      </dl>

      <form onSubmit={submit} className="grid gap-4">
        {error && <Notice tone="danger">{error}</Notice>}
        <NewPasswordFields username={invite.username} password={form.password} confirm={form.confirm}
          onPassword={set("password")} onConfirm={set("confirm")} />
        <Field label="Full name" required>
          <Input value={form.full_name} onChange={e => set("full_name")(e.target.value)} autoComplete="name" required className="h-11" />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Job title">
            <Input value={form.job_title} onChange={e => set("job_title")(e.target.value)} autoComplete="organization-title" className="h-11" />
          </Field>
          <Field label="Contact information" hint="Phone or extension">
            <Input value={form.contact_info} onChange={e => set("contact_info")(e.target.value)} autoComplete="tel" className="h-11" />
          </Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Default shift" hint="Preselected when you add shift-log entries">
            <Select value={form.default_shift} onChange={e => set("default_shift")(e.target.value)}>
              {SHIFTS.map(shift => <option key={shift}>{shift}</option>)}
            </Select>
          </Field>
          <Field label="Theme" hint="Previews here as you choose">
            <Select value={theme} onChange={event => selectTheme(event.target.value, false)}>
              {THEMES.map(option => <option key={option.id} value={option.id}>{option.label}</option>)}
            </Select>
          </Field>
        </div>
        <Button type="submit" variant="primary" icon={UserPlus} loading={loading} disabled={!valid} className="mt-2 h-11 w-full">
          {loading ? "Creating account..." : "Create account"}
        </Button>
        <p className="text-center text-[11px] text-fg-muted">
          Already set up? <Link to="/login" className="font-semibold text-accent-cyan hover:underline">Sign in</Link>
        </p>
      </form>
    </>
  );
}
