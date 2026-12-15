const REDACTED = "[REDACTED]";
const REDACTED_IP = "[REDACTED_IP]";
const sensitiveFieldNames = [
  "authorization", "authorizationheader", "proxyauthorizationheader", "proxyauthorization", "token", "password",
  "passwordhash", "passwd", "passphrase", "pwd", "secret", "apikey", "apikeyheader", "privatekey", "signingkey",
  "credential", "connectionstring", "cookie", "sessionid", "signature", "oauthcode", "authcode", "email", "phone",
  "phonenumber", "mobile", "address", "street", "location",
  "singleline", "latitude", "longitude", "coordinates", "recipient", "username", "userid", "accountid",
  "user", "fullname", "firstname", "lastname", "displayname", "ssn", "socialsecuritynumber", "dateofbirth",
  "birthdate", "dob", "postalcode", "zipcode", "creditcard", "cardnumber", "accountnumber", "auth", "remoteip", "clientip", "ipaddress",
  "forwardedfor", "macaddress", "stageid", "restoreid", "uploadid",
];

const normalizeFieldName = (name: string) => name.replace(/[^a-z0-9]/gi, "").toLowerCase();
const isSensitiveFieldName = (name: string) => {
  const normalized = normalizeFieldName(name);
  return normalized === "name" || sensitiveFieldNames.some(field => normalized === field || normalized.endsWith(field));
};

const sensitiveFieldPattern = "(?:authorization|proxy[_-]?authorization|x[_-]?api[_-]?key|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|token|password|passwd|passphrase|pwd|client[_-]?secret|secret|private[_-]?key|signing[_-]?key|key|credential|connection[_-]?string|cookie|set[_-]?cookie|session[_-]?id|oauth[_-]?code|auth[_-]?code|signature|sig|x-amz-(?:signature|credential|security-token)|(?:user[_-]?)?email|e[_-]?mail|phone|phone[_-]?number|mobile|address|street|location|single[_-]?line|latitude|longitude|coordinates|recipient|username|user[_-]?name|user[_-]?id|account[_-]?id|user|name|full[_-]?name|first[_-]?name|last[_-]?name|display[_-]?name|ssn|social[_-]?security[_-]?number|date[_-]?of[_-]?birth|birthdate|dob|postal[_-]?code|zip[_-]?code|credit[_-]?card|card[_-]?number|account[_-]?number|auth|remote[_-]?ip|ip[_-]?address|client[_-]?ip|forwarded[_-]?for|mac[_-]?address|stage[_-]?id|restore[_-]?id|upload[_-]?id)";
const textFieldPattern = "(?:(?:user[_-]?)?email|e[_-]?mail|phone(?:[_-]?number)?|mobile|address|street|location|single[_-]?line|coordinates|recipient|username|user[_-]?name|name|full[_-]?name|first[_-]?name|last[_-]?name|display[_-]?name)";
const quotedValue = `(?:"(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*')`;
const sensitiveAssignment = new RegExp(
  `(?<prefix>(?:^|[^A-Za-z0-9])"?(?:${sensitiveFieldPattern})"?\\s*[:=]\\s*)(?<value>${quotedValue}|[^\\s,;&}\\]]+)`,
  "gi",
);
const sensitiveTextAssignment = new RegExp(
  `(?<prefix>(?:^|[^A-Za-z0-9])"?(?:${textFieldPattern})"?\\s*[:=]\\s*)(?<value>${quotedValue}|[^,;\\r\\n&}\\]]+)`,
  "gi",
);
const sensitiveQueryParameter = new RegExp(`([?&](?:${sensitiveFieldPattern})=)[^&#\\s]+`, "gi");
const sensitiveLabel = new RegExp(
  `\\b(?:${sensitiveFieldPattern})\\b\\s+(?<value>[^\\s,;]+)`,
  "gi",
);
const cookieHeader = /\b(?:cookie|set-cookie)\s*:\s*[^\r\n]*/gi;
const urlUserInfo = /\b([a-z][a-z0-9+.-]*:\/\/)[^/\s@]*@/gi;
const authorizationScheme = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]+=*/gi;
const privateKeyBlock = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gi;
const jwt = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?![A-Za-z0-9_-])/g;
const prefixedSecret = /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|npm_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])/gi;
const ipv6Candidate = /(?<![A-Fa-f0-9:])[A-Fa-f0-9:]{2,}(?:%[A-Za-z0-9_.-]+)?(?![A-Fa-f0-9:])/g;
const ipv4Candidate = /(?<![A-Fa-f0-9:.])(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}(?::[0-9]{1,5})?(?![A-Fa-f0-9:.])/g;
const macAddress = /(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{2}[:-]){5}[A-Fa-f0-9]{2}(?![A-Fa-f0-9])/g;
const emailAddress = /(?<![A-Z0-9._%+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![A-Z0-9.-])/gi;
const phoneNumber = /(?<![A-Z0-9])(?:\+?1[\s.-]?)?(?:\([0-9]{3}\)|[0-9]{3})[\s.-]?[0-9]{3}[\s.-]?[0-9]{4}(?![A-Z0-9])/gi;
const coordinatePair = /(?<![A-Z0-9.])[+-]?[0-9]{1,3}\.[0-9]{3,}\s*,\s*[+-]?[0-9]{1,3}\.[0-9]{3,}(?![A-Z0-9.])/g;
const sensitiveConsoleContext = /\b(?:authorization|token|password|secret|api[_-]?key|email|phone|address|location|coordinates|recipient|username)\b/i;

function redactAssignment(_match: string, prefix: string, value: string) {
  const quote = value.startsWith('"') ? '"' : value.startsWith("'") ? "'" : "";
  return `${prefix}${quote}${REDACTED}${quote}`;
}

function sanitizeString(value: string): string {
  let sanitized = value
    .replace(privateKeyBlock, REDACTED)
    .replace(cookieHeader, match => `${match.slice(0, match.indexOf(":") + 1)} ${REDACTED}`);

  sanitized = sanitized
    .replace(urlUserInfo, (_match, scheme: string) => `${scheme}${REDACTED}@`)
    .replace(sensitiveQueryParameter, `$1${REDACTED}`)
    .replace(authorizationScheme, (_match, scheme: string) => `${scheme} ${REDACTED}`)
    .replace(sensitiveTextAssignment, redactAssignment)
    .replace(sensitiveAssignment, redactAssignment)
    .replace(sensitiveLabel, (_match, value: string) => _match.replace(value, REDACTED))
    .replace(jwt, REDACTED)
    .replace(prefixedSecret, REDACTED)
    .replace(ipv6Candidate, candidate => candidate.includes("::") || candidate.split(":").length >= 7 ? REDACTED_IP : candidate)
    .replace(ipv4Candidate, REDACTED_IP)
    .replace(macAddress, REDACTED)
    .replace(emailAddress, REDACTED)
    .replace(phoneNumber, REDACTED)
    .replace(coordinatePair, "[REDACTED_COORDINATES]");
  return sanitized.length > 1_000_000 ? "[LOG_REDACTED: message exceeded sanitization limit]" : sanitized;
}

function sanitizeValue(value: unknown, seen = new WeakSet<object>(), depth = 0): unknown {
  if (typeof value === "string") return sanitizeString(value);
  if (value === null || value === undefined || typeof value === "boolean" || typeof value === "number") return value;
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "symbol") return value.toString();
  if (typeof value === "function") return "[Function]";
  if (depth >= 8) return "[LOG_REDACTED: nesting limit]";
  if (value instanceof URL) return sanitizeString(value.toString());
  if (value instanceof URLSearchParams) return sanitizeString(value.toString());
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? "Invalid Date" : value.toISOString();
  if (seen.has(value)) return "[Circular]";

  seen.add(value);
  try {
    if (value instanceof Error) {
      const error = value as Error & { cause?: unknown };
      const result: Record<string, unknown> = {
        name: sanitizeString(error.name),
        message: sanitizeString(error.message),
        stack: error.stack ? sanitizeString(error.stack) : undefined,
      };
      for (const [key, nested] of Object.entries(error).slice(0, 200)) {
        result[key] = isSensitiveFieldName(key) ? REDACTED : sanitizeValue(nested, seen, depth + 1);
      }
      if ("cause" in error && error.cause !== undefined) {
        result.cause = sanitizeValue(error.cause, seen, depth + 1);
      }
      return result;
    }
    if (typeof Headers !== "undefined" && value instanceof Headers) {
      const result: Record<string, unknown> = {};
      for (const [key, nested] of value.entries()) {
        result[key] = isSensitiveFieldName(key) ? REDACTED : sanitizeValue(nested, seen, depth + 1);
      }
      return result;
    }
    if (Array.isArray(value)) return value.slice(0, 200).map(item => sanitizeValue(item, seen, depth + 1));
    if (value instanceof Map) {
      return [...value.entries()].slice(0, 200).map(([key, nested]) => [
        sanitizeValue(key, seen, depth + 1),
        isSensitiveFieldName(String(key)) ? REDACTED : sanitizeValue(nested, seen, depth + 1),
      ]);
    }
    if (value instanceof Set) return [...value].slice(0, 200).map(item => sanitizeValue(item, seen, depth + 1));

    const result: Record<string, unknown> = {};
    for (const [key, nested] of Object.entries(value).slice(0, 200)) {
      result[key] = isSensitiveFieldName(key) ? REDACTED : sanitizeValue(nested, seen, depth + 1);
    }
    return result;
  } catch {
    return "[LOG_REDACTED: object could not be sanitized]";
  } finally {
    seen.delete(value);
  }
}

function sanitizeArguments(args: unknown[]): unknown[] {
  const firstArgument = args[0];
  const sensitiveContext = typeof firstArgument === "string" && sensitiveConsoleContext.test(firstArgument);
  return args.map((argument, index) => {
    if (sensitiveContext && index > 0 && (typeof argument === "string" || typeof argument === "number")) return REDACTED;
    return sanitizeValue(argument);
  });
}

const consoleMethods = [
  "assert", "count", "countReset", "debug", "dir", "dirxml", "error", "group", "groupCollapsed", "info", "log",
  "profile", "profileEnd", "table", "time", "timeEnd", "timeLog", "timeStamp", "trace", "warn",
];
const consoleObject = console as unknown as Record<string, unknown>;
for (const methodName of consoleMethods) {
  const original = consoleObject[methodName];
  if (typeof original !== "function") continue;
  try {
    consoleObject[methodName] = (...args: unknown[]) =>
      (original as (...values: unknown[]) => void).apply(console, sanitizeArguments(args));
  } catch {
    // Keep application startup resilient if a browser exposes a read-only console method.
  }
}
