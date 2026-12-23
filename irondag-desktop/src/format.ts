/** An amount in base units (10^-18 IDAG) as exact IDAG. */
export function formatIdag(units: bigint): string {
  const digits = units.toString().padStart(19, "0");
  const fraction = digits.slice(-18).replace(/0+$/, "");
  return digits.slice(0, -18) + (fraction ? `.${fraction}` : "");
}

/**
 * One CSV field: always quoted, with inner quotes doubled. A field that starts with
 * = + - @, a tab or a carriage return gets a leading ' so a spreadsheet shows it as text
 * instead of running it as a formula.
 */
export function csvField(value: string | number): string {
  let text = String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

/** A positive amount in IDAG that the backend accepts. The backend does the conversion. */
export function isValidAmount(amount: string): boolean {
  return /^\d+(\.\d{1,18})?$/.test(amount.trim()) && /[1-9]/.test(amount);
}
