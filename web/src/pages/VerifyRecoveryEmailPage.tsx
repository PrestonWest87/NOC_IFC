import { useEffect } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, House, Link2Off, LogIn, MailCheck } from "lucide-react";
import api, { getApiErrorMessage } from "../utils/api";
import { signalAuthUserRefresh, useAuth } from "../utils/AuthContext";
import { homePath, ROUTE_TITLES } from "../utils/routeConfig";
import { AuthLayout, AuthMessage, AUTH_LINK } from "../components/AuthLayout";
import { Button } from "../components/ui/Button";
import { Skeleton } from "../components/ui/Data";

/** Submit the recovery-email verification token from the emailed link, then refresh account state in open tabs. */
export function VerifyRecoveryEmailPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const token = params.get("token") ?? "";
  const { user, refreshUser } = useAuth();

  useEffect(() => {
    document.title = "IFC · Verify recovery email";
  }, []);

  // A query, not an effect, so the single-use token is sent once even when React mounts the page twice in development.
  const verify = useQuery({
    queryKey: ["verify-recovery-email", token],
    queryFn: async () => {
      const response = await api.get<{ message?: string }>("/auth/verify-recovery-email", { params: { token } });
      signalAuthUserRefresh();
      await refreshUser();
      return response.data.message || "Your recovery email has been verified.";
    },
    enabled: Boolean(token),
    retry: false,
    staleTime: Infinity,
    gcTime: Infinity,
  });

  const next = user
    ? <Button variant="primary" icon={House} onClick={() => navigate(homePath(user), { replace: true })} className="h-11 w-full">Continue to {ROUTE_TITLES[homePath(user)] ?? "your workspace"}</Button>
    : <Button variant="primary" icon={LogIn} onClick={() => navigate("/login", { replace: true })} className="h-11 w-full">Sign in</Button>;

  return (
    <AuthLayout>
      {!token || verify.isError ? (
        <AuthMessage icon={Link2Off} tone="danger" title="This verification link can't be used"
          description={token ? getApiErrorMessage(verify.error, "This verification link is invalid or expired.") : "This verification link is missing its token."}
          action={<Link to={user ? homePath(user) : "/login"} className={AUTH_LINK}><ArrowLeft className="size-3.5" aria-hidden />{user ? "Back to the workspace" : "Back to sign in"}</Link>}>
          Verification links work once and expire. Signed in, open Account settings, then Recovery email, to resend the link.
        </AuthMessage>
      ) : verify.isPending ? (
        <div role="status" aria-label="Verifying your recovery email" className="grid gap-4">
          <Skeleton className="size-10" /><Skeleton className="h-8 w-3/4" /><Skeleton className="h-4 w-full" />
        </div>
      ) : (
        <AuthMessage icon={MailCheck} tone="success" title="Recovery email verified" description={verify.data} action={next}>
          If you forget your password, request a reset from the sign-in page. An administrator approves it and the reset link is sent to this address.
        </AuthMessage>
      )}
    </AuthLayout>
  );
}
