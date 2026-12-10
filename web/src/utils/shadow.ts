/**
 * Role shadowing: a full administrator previews the app as the union of chosen roles. The roles live in this
 * tab's sessionStorage and travel as the `X-Shadow-Roles` header (and `shadow` WebSocket query); the server
 * honors them only for `system.admin` sessions. Starting or stopping reloads so no cached data outlives the switch.
 */
const KEY = "noc_shadow_roles";

export function getShadowRoles(): string[] {
  try {
    const stored = JSON.parse(sessionStorage.getItem(KEY) || "[]");
    return Array.isArray(stored) ? stored.filter((name): name is string => typeof name === "string") : [];
  } catch {
    return [];
  }
}

/** Comma-separated, URI-escaped role names, or "" when not shadowing. */
export const shadowParam = () => getShadowRoles().map(encodeURIComponent).join(",");

export function clearShadow() {
  sessionStorage.removeItem(KEY);
}

export function startShadow(roles: string[]) {
  sessionStorage.setItem(KEY, JSON.stringify(roles));
  window.location.hash = "#/";
  window.location.reload();
}

export function stopShadow() {
  clearShadow();
  window.location.hash = "#/admin";
  window.location.reload();
}
