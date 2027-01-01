export type Item = Record<string, unknown>;

export const text = (value: unknown): string =>
  value === null || value === undefined || value === "" ? "None" : String(value);

/** Turns a stored code such as "policy_denied" or "task.run" into plain words. */
export const words = (value: unknown): string => {
  const plain = text(value).replace(/[_.]+/g, " ").trim();
  return plain.charAt(0).toUpperCase() + plain.slice(1);
};

export const shortId = (value: unknown): string => {
  const id = text(value);
  return id.length > 18 ? `${id.slice(0, 11)}…${id.slice(-4)}` : id;
};

export const when = (value: unknown): string =>
  typeof value === "number"
    ? new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(value)
    : "Time not recorded";

export type Tone = "clear" | "stop" | "wait";

const CLEAR = new Set(["passed", "pass", "active", "completed", "succeeded", "approved", "ok", "verified", "available"]);
const STOP = new Set(["failed", "fail", "error", "denied", "rejected", "blocked", "critical", "high", "revoked"]);

/** Unknown states stay neutral: the dashboard never upgrades them to a pass. */
export const tone = (value: unknown): Tone => {
  const key = text(value).toLowerCase();
  return CLEAR.has(key) ? "clear" : STOP.has(key) ? "stop" : "wait";
};

/** Reads a list from a plain array or from the named key of a response object. */
export const listFrom = (result: unknown, ...keys: string[]): Item[] => {
  if (Array.isArray(result)) return result as Item[];
  if (result && typeof result === "object") {
    for (const key of keys) {
      const value = (result as Item)[key];
      if (Array.isArray(value)) return value as Item[];
    }
  }
  return [];
};
