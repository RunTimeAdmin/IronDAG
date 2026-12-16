/** An amount in base units (10^-18 IDAG) as exact IDAG. */
export function formatIdag(units: bigint): string {
  const digits = units.toString().padStart(19, "0");
  const fraction = digits.slice(-18).replace(/0+$/, "");
  return digits.slice(0, -18) + (fraction ? `.${fraction}` : "");
}

/** A positive amount in IDAG that the backend accepts. The backend does the conversion. */
export function isValidAmount(amount: string): boolean {
  return /^\d+(\.\d{1,18})?$/.test(amount.trim()) && /[1-9]/.test(amount);
}
