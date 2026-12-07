import { useEffect, useMemo, useState } from "react";
import { useAuth } from "../../utils/AuthContext";
import { Tooltip } from "../ui/Tooltip";

const CENTRAL = "America/Chicago";
const SECONDARY_ZONES = ["America/New_York", "UTC"] as const;

function timeFormat(timeZone: string, hour24: boolean, seconds: boolean) {
  return new Intl.DateTimeFormat("en-US", {
    timeZone, hour: hour24 ? "2-digit" : "numeric", minute: "2-digit", second: seconds ? "2-digit" : undefined,
    hourCycle: hour24 ? "h23" : "h12", timeZoneName: "short",
  });
}
const dateFormat = new Intl.DateTimeFormat("en-US", { timeZone: CENTRAL, weekday: "short", month: "short", day: "numeric" });

/** Split "8:25:07 PM CST" into the digits, AM/PM, and zone so each can be styled. */
function clockParts(format: Intl.DateTimeFormat, now: Date) {
  const parts = format.formatToParts(now);
  const value = (type: Intl.DateTimeFormatPartTypes) => parts.find(part => part.type === type)?.value ?? "";
  const seconds = value("second");
  return {
    digits: `${value("hour")}:${value("minute")}${seconds ? `:${seconds}` : ""}`,
    period: value("dayPeriod"),
    zone: value("timeZoneName"),
  };
}

/**
 * Central Time (with seconds and date) beside Eastern and UTC. Selecting it switches between 12- and 24-hour time
 * for this browser session; the account's Clock format preference sets the starting format. Isolated so its
 * one-second tick re-renders nothing else.
 */
export function ClockWidget() {
  const { user } = useAuth();
  const preferred = Boolean(user?.clock_24h);
  const [shown, setShown] = useState({ preferred, hour24: preferred });
  // A changed account preference replaces any session toggle.
  if (shown.preferred !== preferred) setShown({ preferred, hour24: preferred });
  const hour24 = shown.hour24;

  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  const formats = useMemo(() => ({
    central: timeFormat(CENTRAL, hour24, true),
    secondary: SECONDARY_ZONES.map(zone => timeFormat(zone, hour24, false)),
  }), [hour24]);
  const central = clockParts(formats.central, now);
  const secondary = formats.secondary.map(format => clockParts(format, now));
  const next = hour24 ? "12-hour" : "24-hour";
  const spoken = [central, ...secondary].map(part => `${part.digits} ${part.period} ${part.zone}`.replace(/\s+/g, " ")).join(", ");

  return (
    <Tooltip content={`Select to show ${next} time`}>
      <button type="button" onClick={() => setShown({ preferred, hour24: !hour24 })}
        aria-label={`${spoken}. Select to show ${next} time.`}
        className="flex cursor-pointer items-center gap-3 rounded-sm px-1.5 py-1 leading-none whitespace-nowrap outline-offset-2 hover:bg-surface-raised">
        <time dateTime={now.toISOString()} className="flex items-baseline gap-1.5">
          <span className="font-mono text-sm font-semibold text-fg tabular-nums sm:text-base 3xl:text-lg">{central.digits}</span>
          {central.period && <span className="text-[11px] font-semibold text-fg-secondary">{central.period}</span>}
          <span className="ml-1 text-[11px] text-fg-muted">
            {central.zone}<span className="hidden sm:inline"> · {dateFormat.format(now)}</span>
          </span>
        </time>
        <span className="grid gap-1 border-l border-line pl-3 text-[10px]">
          {secondary.map(part => (
            <span key={part.zone} className="flex items-baseline justify-end gap-1">
              <span className="font-mono text-fg-secondary tabular-nums">{part.digits}{part.period && ` ${part.period}`}</span>
              <span className="w-7 text-fg-muted">{part.zone}</span>
            </span>
          ))}
        </span>
      </button>
    </Tooltip>
  );
}
