import { createContext, useContext } from "react";

import type { Favorite } from "./favorites";

/** Public session user shape returned by `/auth/login` and `/auth/me`. */
export interface User {
  id?: number;
  username: string;
  full_name?: string;
  job_title?: string;
  contact_info?: string;
  default_shift?: string;
  theme?: string;
  clock_24h?: boolean;
  roles?: string[];
  account_type?: "individual" | "display" | string;
  email?: string | null;
  email_verified_at?: string | null;
  recovery_email_status?: "missing" | "unverified" | "pending_approval" | "pending_verification" | "verified" | "exempt" | string;
  pending_email?: string | null;
  is_active?: boolean;
  created_at?: string | null;
  last_login_at?: string | null;
  last_activity_at?: string | null;
  permissions?: string[];
  allowed_site_types?: string[];
  favorites?: Favorite[];
  /** True while a full administrator shadows roles: roles and grants above are the shadowed ones. */
  shadow?: boolean;
}

/** Authentication operations and current browser-session state shared by the SPA. */
export interface AuthContextType {
  user: User | null;
  token: string;
  acceptSession: (user: User, token: string) => void;
  login: (username: string, password: string) => Promise<User>;
  logout: () => void;
  refreshUser: () => Promise<void>;
}

export const AUTH_USER_REFRESH_STORAGE_KEY = "noc-auth-user-refresh";

/** Notify same-origin tabs to refresh user grants without copying credentials. */
export function signalAuthUserRefresh() {
  try {
    // Notify other same-origin tabs without sharing session credentials.
    window.localStorage.setItem(AUTH_USER_REFRESH_STORAGE_KEY, `${Date.now()}-${Math.random()}`);
  } catch {
    // The current tab still refreshes directly when storage is unavailable.
  }
}

export const AuthContext = createContext<AuthContextType>(null!);

/** Read the current SPA authentication context. */
export const useAuth = () => useContext(AuthContext);
