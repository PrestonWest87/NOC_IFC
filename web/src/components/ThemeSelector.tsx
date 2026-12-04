import { useEffect } from "react";
import { useAuth } from "../utils/AuthContext";
import { selectTheme, THEMES, useThemeStore } from "../utils/theme";

/** Render selectable themes and sync a signed-in user's choice to the API. */
export function ThemeSelector() {
  const { user } = useAuth();
  const theme = useThemeStore((state) => state.theme);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "0.6rem" }}>
      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
        {THEMES.map((t) => (
          <button
            key={t.id}
            onClick={() => selectTheme(t.id, Boolean(user))}
            style={{
              background: theme === t.id ? "var(--accent-blue)" : "var(--bg-tertiary)",
              color: theme === t.id ? "#fff" : "var(--text-secondary)",
              border: `1px solid ${theme === t.id ? "var(--accent-blue)" : "var(--border-primary)"}`,
              borderRadius: "var(--radius-sm)",
              padding: "0.5rem 1rem",
              cursor: "pointer",
              fontWeight: theme === t.id ? 700 : 500,
              fontSize: "0.82rem",
              transition: "all 0.15s",
            }}
          >
            {t.label}
          </button>
        ))}
      </div>
      <p style={{ margin: "0.25rem 0 0", fontSize: "0.75rem", color: "var(--text-muted)" }}>
        Theme preference is saved locally.
      </p>
    </div>
  );
}

/** Apply the authenticated user's persisted theme after login or profile refresh. */
export function ThemeSync() {
  const { user } = useAuth();

  useEffect(() => {
    if (user?.theme) useThemeStore.getState().setTheme(user.theme);
  }, [user?.theme]);

  return null;
}
