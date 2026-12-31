import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import axios from "axios";
import { ArrowLeft, KeyRound } from "lucide-react";
import { useAuth, type User } from "../utils/AuthContext";
import { homePath } from "../utils/routeConfig";
import api, { getApiErrorMessage } from "../utils/api";
import { Button } from "../components/ui/Button";
import { Field, Input } from "../components/ui/Form";
import { Notice } from "../components/ui/Badge";
import { AuthHeading, AuthLayout, AUTH_LINK } from "../components/AuthLayout";

interface MicrosoftSsoLoginResponse {
  user: User;
  token: string;
}

/** Completes a short-lived Microsoft sign-in handoff or confirms an explicit link to an existing NOC account. */
export function MicrosoftSsoCallbackPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const { acceptSession } = useAuth();
  const [handoff] = useState(() => {
    const query = new URLSearchParams(location.search);
    return {
      code: query.get("code") ?? "",
      requiresLink: query.get("link") === "1",
      failed: query.get("error") === "microsoft_signin_failed",
    };
  });
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(() => handoff.failed
    ? "Microsoft sign-in was not completed. Try again."
    : handoff.code
      ? ""
      : "This Microsoft sign-in link is missing or expired. Start again.");
  const [loading, setLoading] = useState(false);
  const exchangeRequest = useRef<Promise<MicrosoftSsoLoginResponse> | null>(null);

  useEffect(() => {
    document.title = handoff.requiresLink ? "IFC · Link Microsoft account" : "IFC · Microsoft sign-in";
  }, [handoff.requiresLink]);

  useEffect(() => {
    if (location.search) {
      navigate("/sso/callback", { replace: true });
    }
  }, [location.search, navigate]);

  useEffect(() => {
    if (!handoff.code || handoff.requiresLink || handoff.failed) return;
    exchangeRequest.current ??= api
      .post<MicrosoftSsoLoginResponse>("/auth/microsoft/exchange", { code: handoff.code })
      .then(({ data }) => data);
    const request = exchangeRequest.current;
    let active = true;
    setLoading(true);
    void request
      .then(data => {
        if (!active) return;
        acceptSession(data.user, data.token);
        navigate(homePath(data.user), { replace: true });
      })
      .catch(reason => {
        if (active) setError(getApiErrorMessage(reason, "Unable to complete Microsoft sign-in."));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [acceptSession, handoff, navigate]);

  const submitLink = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    setLoading(true);
    try {
      const { data } = await api.post<MicrosoftSsoLoginResponse>("/auth/microsoft/link", {
        code: handoff.code,
        username: username.trim(),
        password,
      });
      acceptSession(data.user, data.token);
      navigate(homePath(data.user), { replace: true });
    } catch (reason) {
      setError(axios.isAxiosError(reason)
        ? getApiErrorMessage(reason, "Unable to link this Microsoft account.")
        : "Unable to link this Microsoft account.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthLayout>
      <div className="animate-fade-in">
        {handoff.requiresLink && handoff.code && !handoff.failed ? (
          <>
            <Link to="/login" replace className={`${AUTH_LINK} mb-6`}>
              <ArrowLeft className="size-3.5" aria-hidden />Back to sign in
            </Link>
            <AuthHeading
              title="Link your Microsoft account"
              description="Confirm your assigned NOC account once. Your NOC roles and permissions remain managed here."
            />
            {error && <Notice tone="danger">{error}</Notice>}
            <form onSubmit={submitLink} className="mt-4 grid gap-4">
              <Field label="NOC username">
                <Input
                  value={username}
                  onChange={event => setUsername(event.target.value)}
                  maxLength={254}
                  autoComplete="username"
                  autoCapitalize="none"
                  spellCheck={false}
                  autoFocus
                  required
                  className="h-11"
                />
              </Field>
              <Field label="NOC password">
                <Input
                  type="password"
                  value={password}
                  onChange={event => setPassword(event.target.value)}
                  autoComplete="current-password"
                  maxLength={1024}
                  required
                  className="h-11"
                />
              </Field>
              <p className="text-[11px] leading-5 text-fg-muted">
                Microsoft email addresses are not used to find or create NOC accounts. The link can be used once.
              </p>
              <Button type="submit" variant="primary" icon={KeyRound} loading={loading} className="h-11 w-full">
                {loading ? "Linking account..." : "Confirm and continue"}
              </Button>
            </form>
          </>
        ) : (
          <>
            <AuthHeading title="Microsoft sign-in" description="Completing your secure sign-in." />
            {loading && <p role="status" className="text-xs text-fg-muted">Checking your account…</p>}
            {error && <Notice tone="danger">{error}</Notice>}
            <Link to="/login" replace className={`${AUTH_LINK} mt-5`}>
              <ArrowLeft className="size-3.5" aria-hidden />Back to sign in
            </Link>
          </>
        )}
      </div>
    </AuthLayout>
  );
}
