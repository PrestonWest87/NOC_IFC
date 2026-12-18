export type ContactField = "name" | "phone" | "email";

export const CONTACT_FIELD_LIMITS: Record<ContactField, number> = {
  name: 128,
  phone: 64,
  email: 254,
};

const EMAIL_PATTERN = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
const PHONE_EXTENSION = / *(?:ext\.?|x|#) *[0-9]{1,10}$/i;
const PHONE_CORE = /^\+?(?:[0-9]|\([0-9]{1,5}\))[0-9(). -]*$/;

/** Client-side mirror of the server contact rules, so errors can be shown beside the input. */
export function validateContactField(field: ContactField, rawValue: string): string | undefined {
  if (Array.from(rawValue).some(character => character.charCodeAt(0) < 0x20 || character.charCodeAt(0) === 0x7f)) {
    return "Control characters are not allowed.";
  }
  const value = rawValue.trim();
  if (!value) return undefined;
  if (value.length > CONTACT_FIELD_LIMITS[field]) return `Use at most ${CONTACT_FIELD_LIMITS[field]} characters.`;
  if (field === "email" && !EMAIL_PATTERN.test(value)) return "Enter one valid email address.";
  if (field !== "phone") return undefined;

  const extension = PHONE_EXTENSION.exec(value);
  const number = (extension ? value.slice(0, extension.index) : value).trimEnd();
  if (!PHONE_CORE.test(number)) return "Use digits, an optional leading +, common separators, and an optional extension.";
  const opening = (number.match(/\(/g) || []).length;
  const closing = (number.match(/\)/g) || []).length;
  if (opening !== closing || opening > 1) return "Use balanced parentheses.";
  if (opening) {
    const start = number.indexOf("(");
    const end = number.indexOf(")", start + 1);
    if (end < 0 || number.indexOf(")") !== end) return "Use balanced parentheses.";
    if (!/^\d+$/.test(number.slice(start + 1, end))) return "Parentheses must contain digits.";
  }
  const digits = (number.match(/[0-9]/g) || []).length;
  if (digits < 7 || digits > 15) return "Use 7 to 15 phone digits, excluding an optional extension.";
  return undefined;
}
