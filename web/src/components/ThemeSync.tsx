import { useEffect } from "react";
import { useAuth } from "../utils/AuthContext";
import { useThemeStore } from "../utils/theme";

/** Apply the authenticated user's persisted theme after login or profile refresh. */
export function ThemeSync() {
  const { user } = useAuth();

  useEffect(() => {
    if (user?.theme) useThemeStore.getState().setTheme(user.theme);
  }, [user?.theme]);

  return null;
}
