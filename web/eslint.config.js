// ESLint flat config: JS + TypeScript recommended rules, React hooks (including the React Compiler
// rules in the v7 recommended preset), and Fast Refresh boundaries for Vite.
import js from "@eslint/js";
import globals from "globals";
import reactHooks from "eslint-plugin-react-hooks";
import reactRefresh from "eslint-plugin-react-refresh";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist", "public"] },
  {
    files: ["**/*.{ts,tsx}"],
    extends: [js.configs.recommended, ...tseslint.configs.recommended, reactHooks.configs.flat.recommended, reactRefresh.configs.vite],
    languageOptions: { globals: globals.browser },
  },
  {
    // Pages awaiting the redesign, and components only they use. Their remaining findings (untyped
    // API data and effect/memo patterns) are warnings until each page is rewritten; remove a file from
    // this list when its replacement lands. Hook-order and component-identity rules stay errors.
    files: [
      "src/pages/AiopsRcaPage.tsx",
      "src/pages/DashboardPage.tsx",
      "src/pages/KeywordAnalysisPage.tsx",
      "src/pages/OperationalEmailPage.tsx",
      "src/pages/RegionalGridPage.tsx",
      "src/pages/ReportingPage.tsx",
      "src/pages/SettingsPage.tsx",
      "src/pages/ShiftLogbookPage.tsx",
      "src/pages/ThreatHuntingPage.tsx",
      "src/pages/ThreatTelemetryPage.tsx",
      "src/components/AIOpsMap.tsx",
      "src/components/ApplicationSettingsTab.tsx",
      "src/components/EmailContactsSettingsTab.tsx",
      "src/components/NetworkOrdersCircuitsTab.tsx",
      "src/components/OperationalIntegrationSettings.tsx",
      "src/components/SiteContactsDialog.tsx",
      "src/components/UsersRolesTab.tsx",
    ],
    rules: {
      "@typescript-eslint/no-explicit-any": "warn",
      "react-hooks/set-state-in-effect": "warn",
      "react-hooks/preserve-manual-memoization": "warn",
      "react-hooks/use-memo": "warn",
    },
  },
  {
    files: ["vite.config.ts", "scripts/**"],
    languageOptions: { globals: globals.node },
  },
);
