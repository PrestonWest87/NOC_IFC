import { useCallback, useEffect, useState, type ReactNode } from "react";
import axios from "axios";
import api from "./api";
import { clearShadow } from "./shadow";
import { AUTH_USER_REFRESH_STORAGE_KEY, AuthContext, type User } from "./AuthContext";

/** Keep session state in sessionStorage and refresh grants on mount/cross-tab changes. */
export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(() => {
    const stored = sessionStorage.getItem("noc_user");
    return stored ? JSON.parse(stored) : null;
  });
  const [token, setToken] = useState(sessionStorage.getItem("noc_token") ?? "");

  /** Store a server-issued session, whether it came from password login or Microsoft SSO. */
  const acceptSession = useCallback((sessionUser: User, sessionToken: string) => {
    clearShadow();
    sessionStorage.setItem("noc_token", sessionToken);
    sessionStorage.setItem("noc_user", JSON.stringify(sessionUser));
    setUser(sessionUser);
    setToken(sessionToken);
  }, []);

  /** Exchange credentials for a server session and cache the public user/token for this tab. */
  const login = useCallback(async (username: string, password: string) => {
    clearShadow();
    const { data } = await api.post("/auth/login", { username, password });
    acceptSession(data.user, data.token);
    return data.user;
  }, [acceptSession]);

  /** Refresh grants/profile; only an explicit 401 clears the local session. */
  const refreshUser = useCallback(async () => {
    const tok = sessionStorage.getItem("noc_token");
    if (!tok) return;
    try {
      const { data } = await api.get("/auth/me");
      sessionStorage.setItem("noc_user", JSON.stringify(data));
      setUser(data);
    } catch (error) {
      // A brief network/API failure must not log a user out. Only an explicit
      // authentication rejection means that the session is no longer valid.
      if (axios.isAxiosError(error) && error.response?.status === 401) {
        sessionStorage.removeItem("noc_token");
        sessionStorage.removeItem("noc_user");
        setUser(null);
        setToken("");
      } else {
        console.warn("Unable to refresh authenticated user; retaining session", error);
      }
    }
  }, []);

  useEffect(() => {
    const handleUnauthorized = () => {
      setUser(null);
      setToken("");
    };
    const handleStorage = (event: StorageEvent) => {
      if (event.key === AUTH_USER_REFRESH_STORAGE_KEY) void refreshUser();
    };
    window.addEventListener("noc:unauthorized", handleUnauthorized);
    window.addEventListener("storage", handleStorage);
    // refreshUser sets state only after its awaited /auth/me request, never synchronously here.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void refreshUser();
    return () => {
      window.removeEventListener("noc:unauthorized", handleUnauthorized);
      window.removeEventListener("storage", handleStorage);
    };
  }, [refreshUser]);

  /** Revoke the current server session best-effort and clear local state immediately. */
  const logout = useCallback(() => {
    api.post("/auth/logout").catch(() => {});
    clearShadow();
    sessionStorage.removeItem("noc_token");
    sessionStorage.removeItem("noc_user");
    setUser(null);
    setToken("");
  }, []);

  return (
    <AuthContext.Provider value={{ user, token, acceptSession, login, logout, refreshUser }}>
      {children}
    </AuthContext.Provider>
  );
}
