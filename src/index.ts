import { validateIPv4 } from "./validation";
import { getCanonicalProviderName, getProvider } from "./providers/registry";
import { AuthError, UpdateError } from "./providers/types";
import { HeartbeatEnv, Outcome, heartbeatUrl, sendHeartbeat, targetKey } from "./heartbeat";

export type Env = HeartbeatEnv;

function parseBasicAuth(header: string | null): { username: string; password: string } | null {
  if (!header || !header.startsWith("Basic ")) {
    return null;
  }

  let decoded: string;
  try {
    decoded = atob(header.slice(6));
  } catch {
    return null;
  }
  const colon = decoded.indexOf(":");
  if (colon === -1) {
    return null;
  }

  return {
    username: decoded.slice(0, colon),
    password: decoded.slice(colon + 1),
  };
}

export default {
  async fetch(request: Request, env: Env = {}, ctx?: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    // Drop requests not targeting the /update path to reduce logging noise
    if (url.pathname !== "/update" && url.pathname !== "/nic/update") {
      return new Response("Bad Request", { status: 400 });
    }

    const params = url.searchParams;

    const callerIp = request.headers.get("CF-Connecting-IP") || "unknown";
    const hostname = params.get("hostname");
    const ip = params.get("myip") || params.get("ip");
    const auth = parseBasicAuth(request.headers.get("Authorization"));

    // Check for missing fields
    const missing: string[] = [];
    if (!hostname) missing.push("hostname");
    if (!ip) missing.push("myip");
    if (!auth) missing.push("username, password (Basic Auth)");

    if (missing.length > 0) {
      console.log(`[${callerIp}] Request missing fields: ${missing.join(", ")}`);
      return new Response(`Missing required fields: ${missing.join(", ")}`, { status: 400 });
    }

    const providerName = auth!.username;
    const token = auth!.password;

    // Validate provider. The response names neither the provider sent nor the
    // valid ones: the README lists them, and a caller probing the worker learns
    // nothing it could use to reach a provider's API.
    const provider = getProvider(providerName);
    if (!provider) {
      console.log(`[${callerIp}] Invalid provider: ${providerName}`);
      return new Response("Invalid provider", { status: 400 });
    }

    // Validate IP
    const ipResult = validateIPv4(ip!);
    if (!ipResult.valid) {
      console.log(`[${callerIp}] Invalid IP: ${ip} - ${ipResult.error}`);
      return new Response(ipResult.error!, { status: 400 });
    }

    // Update firewall. Named by the provider's own name, as its key in
    // HEARTBEAT_TARGETS is, whichever alias the client sent.
    const canonicalName = getCanonicalProviderName(providerName)!;
    const target = `${canonicalName} firewall "${hostname}" with IP ${ip}`;
    let response: Response;
    let error: string | undefined;
    // A refused token is reported only for a listed target (src/heartbeat.ts),
    // as anyone can send one.
    let outcome: Outcome = "success";
    try {
      console.log(`[${callerIp}] Updating ${target}`);
      await provider.updateFirewall(token, hostname!, ip!);
      console.log(`[${callerIp}] Successfully updated ${canonicalName} firewall "${hostname}"`);
      response = new Response("success", { status: 200 });
    } catch (err) {
      error = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
      outcome = err instanceof AuthError ? "refused" : "failure";
      if (err instanceof AuthError) {
        console.log(`[${callerIp}] Auth failure for ${canonicalName}: ${err.message}`);
        response = new Response("unauthorized", { status: 401 });
      } else if (err instanceof UpdateError) {
        console.log(`[${callerIp}] Update error for ${canonicalName}: ${err.message}`);
        response = new Response("Failed to update firewall", { status: 400 });
      } else {
        console.error(`[${callerIp}] Provider error for ${canonicalName}:`, err);
        response = new Response("Internal server error", { status: 500 });
      }
    }

    const pingUrl = heartbeatUrl(env, targetKey(canonicalName, hostname!), outcome);
    if (pingUrl) {
      const summary = error ? `Failed to update ${target}\n${error}` : `Updated ${target}`;
      const ping = sendHeartbeat(pingUrl, summary);
      // Ping in the background so a slow monitor never delays the DDNS client.
      if (ctx) {
        ctx.waitUntil(ping);
      } else {
        await ping;
      }
    }

    return response;
  },
};
