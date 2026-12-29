const CHICAGO = "America/Chicago";

const DEFAULT_OPTIONS: Intl.DateTimeFormatOptions = {
  month: "short", day: "numeric", year: "numeric",
  hour: "2-digit", minute: "2-digit", timeZone: CHICAGO,
};

const DATE_OPTIONS: Intl.DateTimeFormatOptions = {
  month: "short", day: "numeric", year: "numeric", timeZone: CHICAGO,
};

const TIME_OPTIONS: Intl.DateTimeFormatOptions = {
  hour: "2-digit", minute: "2-digit", timeZone: CHICAGO,
};

/** Parse database timestamps as UTC when they omit an explicit offset. */
export function ensureUtcDate(d: string | Date): Date {
  if (d instanceof Date) return d;
  
  // If it's a string and doesn't contain a timezone marker (Z or +/- offset), append 'Z'
  if (typeof d === "string" && !d.endsWith("Z") && !/[+-]\d{2}:\d{2}$/.test(d)) {
    return new Date(`${d}Z`);
  }
  return new Date(d);
}

/** Format a date in America/Chicago, returning `fallback` for missing/invalid values. */
export function formatInChicago(
  d: string | Date | null | undefined,
  options?: Intl.DateTimeFormatOptions,
  fallback = "Unknown"
): string {
  if (!d) return fallback;
  try {
    const dateObj = ensureUtcDate(d);
    return dateObj.toLocaleString("en-US", options ?? DEFAULT_OPTIONS);
  } catch {
    return String(d);
  }
}

/** Format only the calendar date in America/Chicago. */
export function formatDateInChicago(
  d: string | Date | null | undefined,
  fallback = "Unknown"
): string {
  if (!d) return fallback;
  try {
    const dateObj = ensureUtcDate(d);
    return dateObj.toLocaleDateString("en-US", DATE_OPTIONS);
  } catch {
    return String(d);
  }
}

/** Format only the clock time in America/Chicago. */
export function formatTimeInChicago(
  d: string | Date | null | undefined,
  fallback = ""
): string {
  if (!d) return fallback;
  try {
    const dateObj = ensureUtcDate(d);
    return dateObj.toLocaleTimeString("en-US", TIME_OPTIONS);
  } catch {
    return String(d);
  }
}

/** Return an ISO `YYYY-MM-DD` calendar string using America/Chicago wall time. */
export function chicagoDateString(d?: string | Date): string {
  const date = d ? ensureUtcDate(d) : new Date();
  const parts = new Intl.DateTimeFormat("en-CA", { // en-CA formats as YYYY-MM-DD
    timeZone: CHICAGO, year: "numeric", month: "2-digit", day: "2-digit",
  }).formatToParts(date);
  const get = (t: string) => parts.find((p) => p.type === t)?.value ?? "00";
  return `${get("year")}-${get("month")}-${get("day")}`;
}

/** Return America/Chicago wall-clock fields suitable for date/time inputs. */
export function chicagoDateTimeInputs(d: Date): { date: string; time: string } {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: CHICAGO,
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  }).formatToParts(d);
  const get = (type: string) => parts.find(part => part.type === type)?.value ?? "00";
  return {
    date: `${get("year")}-${get("month")}-${get("day")}`,
    time: `${get("hour")}:${get("minute")}`,
  };
}

/** Construct a `Date` from the current America/Chicago wall-clock components. */
export function chicagoNow(): Date {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: CHICAGO,
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  }).formatToParts(new Date());
  const get = (t: string) => parseInt(parts.find((p) => p.type === t)?.value ?? "0");
  return new Date(get("year"), get("month") - 1, get("day"), get("hour"), get("minute"), get("second"));
}

/** Format a compact date/time label in America/Chicago. */
export function formatShortInChicago(
  d: string | Date | null | undefined,
  fallback = "—"
): string {
  if (!d) return fallback;
  try {
    const dateObj = ensureUtcDate(d);
    return dateObj.toLocaleDateString("en-US", {
      month: "short", day: "numeric", year: "numeric",
      hour: "2-digit", minute: "2-digit", timeZone: CHICAGO,
    });
  } catch {
    return String(d);
  }
}

const _MONTHS = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];

/** Render the date portion of an ETR ISO string without timezone conversion. */
export function formatEtrDate(isoStr: string | null | undefined): string {
  if (!isoStr) return "Unknown";
  const d = isoStr.substring(0, 10);
  if (d.length < 10) return isoStr;
  const [y, m, day] = d.split("-").map(Number);
  return `${_MONTHS[m - 1]} ${day}, ${y}`;
}
