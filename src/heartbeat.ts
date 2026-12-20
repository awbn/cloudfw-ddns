// Optional heartbeat reporting to any push/heartbeat monitor (Healthchecks.io,
// Uptime Kuma push monitors, etc.). After each firewall update that reaches a
// provider, the worker POSTs to a success or a failure URL (but see below for
// a refused token). URLs are used verbatim — no vendor-specific URL building —
// and any may be unset, in which case that outcome sends nothing. The request
// body carries a short summary, which some services (e.g. Healthchecks.io) show
// in their event log and others ignore.
//
// URLs come from `HEARTBEAT_TARGETS`, a JSON object keyed by
// "<provider>:<hostname>", so each DDNS client has a monitor of its own; a
// target it does not list uses `HEARTBEAT_URL` / `HEARTBEAT_FAIL_URL`.
//
// Nothing is reported for requests rejected before reaching a provider (bad
// path, missing fields, unknown provider, invalid IP). A token the provider
// refused is reported only for a target `HEARTBEAT_TARGETS` lists: anyone can
// send a wrong token, so a caller must at least know the exact hostname to mark
// a monitor down, and the defaults never hear of one.

const TIMEOUT_MS = 10_000;
// The summary's longest: a batch's error joins every target's, each with the
// provider's response, which a monitor need not hold in full.
export const MAX_SUMMARY_LENGTH = 1_000;
const TRUNCATED = "… (truncated)";

export interface HeartbeatEnv {
  /** Pinged when an update succeeds, for a target `HEARTBEAT_TARGETS` does not list. */
  HEARTBEAT_URL?: string;
  /** Pinged when an update fails, for a target `HEARTBEAT_TARGETS` does not list. */
  HEARTBEAT_FAIL_URL?: string;
  /** JSON: { "<provider>:<hostname>": { "url"?: string, "fail_url"?: string } }. */
  HEARTBEAT_TARGETS?: string;
}

interface TargetUrls {
  url?: string;
  fail_url?: string;
}

/**
 * The targets in `HEARTBEAT_TARGETS`, or `undefined` when it is unset or not an
 * object of `{ url?, fail_url? }` string entries. A bad value is logged (never
 * its contents, which hold the monitors' secrets) and ignored, so a mistake in
 * it never affects the DDNS response.
 */
function parseTargets(raw: string | undefined): Record<string, TargetUrls> | undefined {
  if (!raw) {
    return undefined;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    console.error("HEARTBEAT_TARGETS is not valid JSON; using HEARTBEAT_URL and HEARTBEAT_FAIL_URL");
    return undefined;
  }
  const isUrls = (value: unknown): value is TargetUrls =>
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.entries(value).every(
      ([key, url]) => (key === "url" || key === "fail_url") && typeof url === "string"
    );
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    Array.isArray(parsed) ||
    !Object.values(parsed).every(isUrls)
  ) {
    console.error(
      'HEARTBEAT_TARGETS must be an object of { "url", "fail_url" } entries; using HEARTBEAT_URL and HEARTBEAT_FAIL_URL'
    );
    return undefined;
  }
  return parsed as Record<string, TargetUrls>;
}

/**
 * How an update ended: it succeeded, it failed after the provider accepted the
 * token, or the provider refused the token.
 */
export type Outcome = "success" | "failure" | "refused";

/** The key a target is listed under in `HEARTBEAT_TARGETS`. */
export function targetKey(provider: string, hostname: string): string {
  return `${provider}:${hostname}`;
}

/**
 * The URL to ping for this target and outcome, or `undefined` if none is
 * configured. A listed target uses its own entry alone: a URL it leaves out
 * sends nothing, rather than falling back to the defaults it was listed to
 * keep apart from; a refused token is a failure for it. An unlisted target
 * uses the defaults, and a refused token sends nothing.
 */
export function heartbeatUrl(env: HeartbeatEnv, target: string, outcome: Outcome): string | undefined {
  const targets = parseTargets(env.HEARTBEAT_TARGETS);
  if (targets && Object.hasOwn(targets, target)) {
    const entry = targets[target];
    return (outcome === "success" ? entry.url : entry.fail_url) || undefined;
  }
  if (outcome === "refused") {
    return undefined;
  }
  return (outcome === "success" ? env.HEARTBEAT_URL : env.HEARTBEAT_FAIL_URL) || undefined;
}

/** The summary, cut to MAX_SUMMARY_LENGTH characters with a marker saying so. */
export function capSummary(summary: string): string {
  return summary.length <= MAX_SUMMARY_LENGTH
    ? summary
    : summary.slice(0, MAX_SUMMARY_LENGTH - TRUNCATED.length) + TRUNCATED;
}

export async function sendHeartbeat(url: string, summary: string): Promise<void> {
  try {
    const resp = await fetch(url, {
      method: "POST",
      body: capSummary(summary),
      headers: { "Content-Type": "text/plain" },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!resp.ok) {
      console.error(`Heartbeat ping failed: ${resp.status}`);
    }
  } catch (err) {
    // Monitoring must never affect the DDNS response.
    console.error("Heartbeat ping failed:", err);
  }
}
