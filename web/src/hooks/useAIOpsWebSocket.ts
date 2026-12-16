import { useEffect, useRef, useState } from "react";
import { triggerCriticalNotification } from "../utils/notifications";
import { useAppStore, type DashboardPayload } from "../store/useAppStore";
import { useQueryClient } from "@tanstack/react-query";
import { useAuth } from "../utils/AuthContext";
import { shadowParam } from "../utils/shadow";
import { hasActionPermission, hasPagePermission } from "../utils/permissions";

/**
 * Open the authorized AIOps stream using the browser's query-token constraint,
 * merge pushes into shared/query state, and retry transient closes with backoff.
 * Policy close code 1008 stops retries after an authentication/permission denial.
 */
export function useAIOpsWebSocket() {
  const queryClient = useQueryClient();
  const { token, user } = useAuth();
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [connected, setConnected] = useState(false);
  
  const setStoreDashboard = useAppStore((s) => s.setDashboard);
  const setStoreConnected = useAppStore((s) => s.setConnected);
  const setInvestigatingSite = useAppStore((s) => s.setInvestigatingSite);
  const setSendMessage = useAppStore((s) => s.setSendMessage);
  
  // The hub serves the Active Board, so it refuses users without that tab.
  const canConnect = hasPagePermission(user, "AIOps RCA") && hasActionPermission(user, "tab.aiops-rca.board");
  // Reconnect when roles or permissions change, so the server re-applies site filtering.
  const grantsKey = `${user?.roles?.join(",")}|${user?.permissions?.join(",")}`;

  const wsRef = useRef<WebSocket | null>(null);
  const retryRef = useRef(0);
  const knownAlertIds = useRef(new Set<string>());

  useEffect(() => {
    // Expose the send method globally so pages can broadcast
    const sendMessage = (msg: unknown) => {
      if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
        wsRef.current.send(JSON.stringify(msg));
      }
    };
    setSendMessage(sendMessage);

    let stopped = false;
    let authorizationRejected = false;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;

    function connect() {
      if (stopped || !token || !canConnect) return;
      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const host = window.location.host;
      const ws = new WebSocket(`${protocol}//${host}/ws?token=${encodeURIComponent(token)}${shadowParam() ? `&shadow=${encodeURIComponent(shadowParam())}` : ""}`);
      wsRef.current = ws;

      ws.onopen = () => {
        setConnected(true);
        setStoreConnected(true);
        retryRef.current = 0;
      };

      ws.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data) as DashboardPayload;

          // Catch UI State Echoes
          if (payload.type === "INVESTIGATING_UPDATE" && payload.site) {
            setInvestigatingSite(payload.site, payload.is_investigating ?? false);
            return;
          }

          // Catch Database Resync Requests
          if (payload.type === "RCA_UPDATE") {
            queryClient.invalidateQueries({ queryKey: ["rca-dashboard"] });
            queryClient.invalidateQueries({ queryKey: ["rca-analyze"] });
            return;
          }
            
           setData(payload);
           setStoreDashboard(payload);

           // Keep the AIOps query cache in sync with the push channel. This
           // also works in background tabs where browser timers are throttled.
           if (payload.type === "dashboard_update") {
             queryClient.setQueryData<DashboardPayload>(["rca-dashboard"], (current) => {
               // The push payload does not contain locations. Do not create a
               // partial query result before the page's initial GET completes.
                if (!current) return current;
                return {
                  ...current,
                  alerts: payload.alerts ?? current?.alerts ?? [],
                  events: payload.events ?? current?.events ?? [],
                  grid: payload.grid ?? current?.grid ?? [],
                  active_issue_counts: payload.active_issue_counts ?? current?.active_issue_counts ?? {},
                };
             });
           }

           // Only the IDs in the latest alert list are kept, so the set does not grow for the life of the tab.
           const seen = knownAlertIds.current;
           if (Array.isArray(payload.alerts)) knownAlertIds.current = new Set();
           for (const alert of payload.alerts ?? []) {
            const a = alert as Record<string, unknown>;
            const id = String(a.id ?? "");
            if (id) knownAlertIds.current.add(id);
            if (id && !seen.has(id)) {
              if (a.severity === "CRITICAL" || a.severity === "HIGH") {
                triggerCriticalNotification(
                  id,
                  `Critical Alert: ${a.node_name ?? "Unknown"}`,
                  `${a.severity} — ${a.mapped_location ?? "Unknown location"}`,
                );
              }
            }
          }
        } catch {
          // ignore malformed messages
        }
      };

      ws.onclose = (event) => {
        setConnected(false);
        setStoreConnected(false);
        wsRef.current = null;
        if (event.code === 1008) {
          authorizationRejected = true;
          return;
        }
        if (authorizationRejected) return;
        const delay = Math.min(1000 * Math.pow(2, retryRef.current), 30000);
        retryRef.current++;
        if (!stopped) retryTimer = setTimeout(connect, delay);
      };

      ws.onerror = () => {
        ws.close();
      };
    }

    connect();

    return () => {
      stopped = true;
      if (retryTimer) clearTimeout(retryTimer);
      if (wsRef.current) {
        wsRef.current.close();
      }
    };
  }, [token, canConnect, grantsKey, setStoreDashboard, setStoreConnected, setSendMessage, setInvestigatingSite, queryClient]);

  return { data, connected };
}
