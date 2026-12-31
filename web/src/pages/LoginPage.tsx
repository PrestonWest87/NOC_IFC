import { useEffect, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import axios from "axios";
import { ArrowLeft, KeyRound, LogIn, MailCheck } from "lucide-react";
import { useAuth } from "../utils/AuthContext";
import { homePath } from "../utils/routeConfig";
import api, { getApiErrorMessage } from "../utils/api";
import { Button } from "../components/ui/Button";
import { Field, Input } from "../components/ui/Form";
import { Notice } from "../components/ui/Badge";
import { AuthHeading, AuthLayout, AuthMessage, AUTH_LINK } from "../components/AuthLayout";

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
    <AuthLayout>
      <div key={pathname} className="animate-fade-in">
        {resetMode
          ? <ResetRequest initialIdentifier={(state as { identifier?: string } | null)?.identifier ?? ""} />
          : <SignIn username={username} setUsername={setUsername} />}
      </div>
    </AuthLayout>
  );
}

function SignIn({ username, setUsername }: { username: string; setUsername: (value: string) => void }) {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [microsoftEnabled, setMicrosoftEnabled] = useState(false);

  useEffect(() => {
    let active = true;
    api.get<{ enabled: boolean }>("/auth/microsoft/status")
      .then(({ data }) => {
        if (active) setMicrosoftEnabled(data.enabled === true);
      })
      .catch(() => {
        if (active) setMicrosoftEnabled(false);
      });
    return () => { active = false; };
  }, []);

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    setLoading(true);
    try {
      navigate(homePath(await login(username, password)), { replace: true });
    } catch (reason) {
      setError(axios.isAxiosError(reason) && reason.response?.status === 401 ? "Invalid credentials" : getApiErrorMessage(reason, "Unable to sign in."));
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <AuthHeading title="Sign in to your workspace" description="Use your assigned NOC account credentials." />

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

      {microsoftEnabled && (
        <>
          <div className="my-5 flex items-center gap-3 text-[10px] font-semibold uppercase tracking-wider text-fg-muted">
            <span className="h-px flex-1 bg-line" />
            <span>or</span>
            <span className="h-px flex-1 bg-line" />
          </div>
          <Button
            type="button"
            variant="secondary"
            icon={LogIn}
            className="h-11 w-full"
            onClick={() => window.location.assign("/api/v1/auth/microsoft/start")}
          >
            Continue with Microsoft
          </Button>
        </>
      )}
    </>
  );
}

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
      <AuthMessage icon={MailCheck} tone="success" title="Request received" description={message}
        action={<Link to="/login" replace className={AUTH_LINK}><ArrowLeft className="size-3.5" aria-hidden />Back to sign in</Link>}>
        <ol className="grid gap-3">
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
      </AuthMessage>
    );
  }

  return (
    <>
      <Link to="/login" replace className={`${AUTH_LINK} mb-6`}><ArrowLeft className="size-3.5" aria-hidden />Back to sign in</Link>
      <AuthHeading title="Reset your password" description="Enter your username or approved recovery email. A user administrator reviews every request before a reset link is sent." />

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
