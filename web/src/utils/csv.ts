/** Build an Excel-friendly CSV while preserving commas, quotes, and line breaks in cells. */
export function buildCsv(headers: readonly string[], rows: readonly (readonly unknown[])[]): string {
  const cell = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
  return `\uFEFF${[headers, ...rows].map(row => row.map(cell).join(",")).join("\r\n")}\r\n`;
}

/** Trigger a browser download for a CSV table. */
export function downloadCsv(
  filename: string,
  headers: readonly string[],
  rows: readonly (readonly unknown[])[],
): void {
  const url = URL.createObjectURL(new Blob([buildCsv(headers, rows)], { type: "text/csv;charset=utf-8;" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

/** Neutralize a cell that a spreadsheet would run as a formula (leading =, +, -, @, tab, or CR). */
export function csvSafe(value: string) {
  return /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
}

/**
 * Parse CSV text (quoted fields, doubled quotes, CR/LF, a leading BOM) into records keyed by header, lower-cased
 * and trimmed. Blank rows are skipped; a row with more cells than the header throws. Values are trimmed, and the
 * apostrophe `csvSafe` adds before a leading =, +, -, or @ is removed, so exports re-import unchanged.
 */
export function parseCsvRecords(text: string): Record<string, string>[] {
  const rows: string[][] = [[]];
  let field = "";
  let quoted = false;
  const source = text.replace(/^﻿/, "");
  for (let index = 0; index < source.length; index++) {
    const char = source[index];
    if (quoted) {
      if (char === '"' && source[index + 1] === '"') { field += '"'; index++; }
      else if (char === '"') quoted = false;
      else field += char;
    } else if (char === '"' && field === "") quoted = true;
    else if (char === ",") { rows[rows.length - 1].push(field); field = ""; }
    else if (char === "\n" || char === "\r") {
      rows[rows.length - 1].push(field); field = "";
      if (char === "\r" && source[index + 1] === "\n") index++;
      rows.push([]);
    } else field += char;
  }
  if (quoted) throw new Error("CSV could not be parsed: a quoted field is not closed.");
  rows[rows.length - 1].push(field);
  const [header = [], ...body] = rows.filter(row => row.some(cell => cell.trim() !== ""));
  const keys = header.map(cell => cell.trim().toLowerCase());
  if (!keys.length) throw new Error("CSV must include a header row.");
  return body.map((row, index) => {
    if (row.length > keys.length) throw new Error(`CSV row ${index + 2} has more values than the header row.`);
    return Object.fromEntries(keys.map((key, column) => {
      const value = (row[column] ?? "").trim();
      return [key, /^'[=+\-@]/.test(value) ? value.slice(1) : value];
    }));
  });
}
