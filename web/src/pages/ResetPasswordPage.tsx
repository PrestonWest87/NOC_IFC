import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import axios from "axios";
import { ArrowLeft, CircleCheck, KeyRound, Link2Off, LogIn } from "lucide-react";
import api, { getApiErrorMessage } from "../utils/api";
import { AuthHeading, AuthLayout, AuthMessage, AUTH_LINK, MIN_PASSWORD, NewPasswordFields } from "../components/AuthLayout";
import { Button } from "../components/ui/Button";
import { Notice } from "../components/ui/Badge";

/** True when the API rejected the link itself (used, expired, or unknown) rather than the password. */
const isInvalidToken = (reason: unknown) =>
  axios.isAxiosError(reason) && (reason.response?.data as { detail?: { code?: string } } | undefined)?.detail?.code === "invalid_reset_token";

/** Complete a token-authorized password reset. The server signs the account out everywhere when it succeeds. */
export function ResetPasswordPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const token = params.get("token") ?? "";
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [outcome, setOutcome] = useState<{ done: string } | { invalid: string } | null>(() => token ? null : { invalid: "This reset link is missing its token." });
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const valid = password.length >= MIN_PASSWORD && password === confirm;

  useEffect(() => {
    document.title = "IFC · Choose a new password";
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!valid) return;
    setError("");
    setLoading(true);
    try {
      const response = await api.post<{ message: string }>("/auth/reset-password", { token, new_password: password });
      setOutcome({ done: response.data.message });
    } catch (reason) {
      if (isInvalidToken(reason)) setOutcome({ invalid: getApiErrorMessage(reason, "This password-reset link is invalid or expired.") });
      else setError(getApiErrorMessage(reason, "Unable to reset your password."));
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthLayout>
      {outcome && "done" in outcome ? (
        <AuthMessage icon={CircleCheck} tone="success" title="Password updated" description={outcome.done}
          action={<Button variant="primary" icon={LogIn} onClick={() => navigate("/login", { replace: true })} className="h-11 w-full">Sign in</Button>}>
          You have been signed out on every other device and browser. Sign in again there with the new password.
        </AuthMessage>
      ) : outcome ? (
        <AuthMessage icon={Link2Off} tone="danger" title="This reset link can't be used" description={outcome.invalid}
          action={<>
            <Link to="/forgot-password" className={AUTH_LINK}><KeyRound className="size-3.5" aria-hidden />Request a new link</Link>
            <Link to="/login" className={AUTH_LINK}><ArrowLeft className="size-3.5" aria-hidden />Back to sign in</Link>
          </>}>
          Reset links work once and expire 60 minutes after an administrator approves the request. Request a new one and an administrator will review it again.
        </AuthMessage>
      ) : (
        <div className="animate-fade-in">
          <Link to="/login" className={`${AUTH_LINK} mb-6`}><ArrowLeft className="size-3.5" aria-hidden />Back to sign in</Link>
          <AuthHeading title="Choose a new password" description="Your reset request was approved. Setting a new password signs your account out everywhere else." />
          <form onSubmit={submit} className="grid gap-4">
            {error && <Notice tone="danger">{error}</Notice>}
            <NewPasswordFields label="New password" password={password} confirm={confirm} onPassword={setPassword} onConfirm={setConfirm} />
            <Button type="submit" variant="primary" icon={KeyRound} loading={loading} disabled={!valid} className="mt-2 h-11 w-full">
              {loading ? "Updating password..." : "Update password"}
            </Button>
          </form>
        </div>
      )}
    </AuthLayout>
  );
}
