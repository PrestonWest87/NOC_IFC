import { toast } from "./toast";

const seenIds = new Set<string>();

/**
 * Alert once per incident ID: an in-app toast linking to AIOps RCA, plus a browser notification
 * (which also reaches the operator when the tab is in the background). The dedupe key is released after an hour.
 */
export function triggerCriticalNotification(
  id: string | number,
  title: string,
  body: string,
): void {
  const key = String(id);
  if (seenIds.has(key)) return;
  seenIds.add(key);

  toast({ key: `critical-${key}`, tone: "danger", title, message: body, duration: 10_000, action: { label: "Open AIOps RCA", href: "#/aiops-rca" } });

  if (!("Notification" in window)) return;
  if (Notification.permission === "granted") {
    new Notification(title, { body });
  } else if (Notification.permission !== "denied") {
    Notification.requestPermission().then((perm) => {
      if (perm === "granted") {
        new Notification(title, { body });
      }
    });
  }

  // GC old entries after 1 hour
  setTimeout(() => seenIds.delete(key), 3600_000);
}
