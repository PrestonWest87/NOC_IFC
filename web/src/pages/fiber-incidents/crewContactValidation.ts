import { validateContactField, type ContactField } from "../../utils/contactValidation";

export type CrewContactField = "leadName" | "phone" | "email";
export type CrewContactErrors = Partial<Record<CrewContactField, string>>;
export type CrewContactValues = Record<CrewContactField, string>;

const CONTACT_FIELDS: readonly [CrewContactField, ContactField][] = [
  ["leadName", "name"],
  ["phone", "phone"],
  ["email", "email"],
];

export function validateCrewContact(values: CrewContactValues): CrewContactErrors {
  const errors: CrewContactErrors = {};
  for (const [field, validationField] of CONTACT_FIELDS) {
    const error = validateContactField(validationField, values[field]);
    if (error) errors[field] = error;
  }
  if (!values.phone.trim() && !values.email.trim()) {
    const required = "Enter at least a phone number or an email address.";
    errors.phone ??= required;
    errors.email ??= required;
  }
  return errors;
}

export function readFieldValidation(error: unknown): { fields: string[]; message: string } | null {
  const response = (error as { response?: { data?: { detail?: unknown } } })?.response;
  const detail = response?.data?.detail;
  if (!detail || typeof detail !== "object" || Array.isArray(detail)) return null;
  const value = detail as { fields?: unknown; message?: unknown };
  if (!Array.isArray(value.fields) || typeof value.message !== "string") return null;
  return {
    fields: value.fields.filter((field): field is string => typeof field === "string"),
    message: value.message,
  };
}

export function hasCrewContactErrors(errors: CrewContactErrors): boolean {
  return Object.keys(errors).length > 0;
}
