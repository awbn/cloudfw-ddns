import { describe, it, expect, vi, beforeEach } from "vitest";
import handler from "../src/index";
import { MAX_SUMMARY_LENGTH, capSummary, sendHeartbeat } from "../src/heartbeat";

const OK_URL = "https://kuma.example/api/push/tok?status=up&msg=OK";
const FAIL_URL = "https://kuma.example/api/push/tok?status=down&msg=failed";
const BOTH = { HEARTBEAT_URL: OK_URL, HEARTBEAT_FAIL_URL: FAIL_URL };
const FW_ID = "abc12345-1234-1234-1234-abc123456789";

const firewall = {
  id: FW_ID,
  name: "test",
  inbound_rules: [{ protocol: "tcp", ports: "22", sources: { addresses: [] } }],
  outbound_rules: [],
  droplet_ids: [],
  tags: [],
};

function makeRequest(params: Record<string, string>, username = "do", password = "token"): Request {
  const url = new URL("https://example.com/update");
  for (const [k, v] of Object.entries(params)) {
    url.searchParams.set(k, v);
  }
  return new Request(url.toString(), {
    headers: { Authorization: `Basic ${btoa(`${username}:${password}`)}` },
  });
}

// Stubs fetch: heartbeat URLs answer 200; provider API calls answer with
// `providerStatus` and the DigitalOcean firewall above.
function mockFetch(providerStatus = 200) {
  const fn = vi.fn((url: string) => {
    const status = url.startsWith("https://kuma.example/") ? 200 : providerStatus;
    return Promise.resolve({
      ok: status >= 200 && status < 300,
      status,
      json: () => Promise.resolve({ firewall }),
      text: () => Promise.resolve(""),
    });
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

function heartbeatCalls(fn: ReturnType<typeof mockFetch>) {
  return fn.mock.calls.filter(([url]) => String(url).startsWith("https://kuma.example/"));
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("heartbeat", () => {
  it("does not ping when no heartbeat URLs are set", async () => {
    const fn = mockFetch();
    const resp = await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }));
    expect(resp.status).toBe(200);
    expect(heartbeatCalls(fn)).toHaveLength(0);
  });

  it("pings HEARTBEAT_URL verbatim on success", async () => {
    const fn = mockFetch();
    const resp = await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }), BOTH);

    expect(resp.status).toBe(200);
    const calls = heartbeatCalls(fn);
    expect(calls).toHaveLength(1);
    expect(calls[0][0]).toBe(OK_URL);
    expect((calls[0] as any)[1].method).toBe("POST");
    expect((calls[0] as any)[1].body).toContain("1.2.3.4");
  });

  it("pings HEARTBEAT_FAIL_URL verbatim on a provider failure, without leaking the token", async () => {
    const fn = mockFetch(500);
    const resp = await handler.fetch(
      makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }, "do", "secret-token"),
      BOTH
    );

    expect(resp.status).toBe(500);
    const calls = heartbeatCalls(fn);
    expect(calls).toHaveLength(1);
    expect(calls[0][0]).toBe(FAIL_URL);
    const body = (calls[0] as any)[1].body as string;
    expect(body).toContain("ProviderError");
    expect(body).not.toContain("secret-token");
  });

  it("does not ping the defaults for a token the provider refuses, which any caller can send", async () => {
    const fn = mockFetch(401);
    const resp = await handler.fetch(
      makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }, "do", "guessed-token"),
      BOTH
    );
    expect(resp.status).toBe(401);
    expect(heartbeatCalls(fn)).toHaveLength(0);
  });

  it("sends nothing for an outcome whose URL is unset", async () => {
    const fn = mockFetch(500);
    const resp = await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }), {
      HEARTBEAT_URL: OK_URL,
    });
    expect(resp.status).toBe(500);
    expect(heartbeatCalls(fn)).toHaveLength(0);

    const fn2 = mockFetch();
    await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }), {
      HEARTBEAT_FAIL_URL: FAIL_URL,
    });
    expect(heartbeatCalls(fn2)).toHaveLength(0);
  });

  it("does not ping for requests rejected before reaching a provider", async () => {
    const fn = mockFetch();
    const env = BOTH;

    await handler.fetch(new Request("https://example.com/wp-login.php"), env);
    await handler.fetch(new Request("https://example.com/update"), env);
    await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }, "aws"), env);
    await handler.fetch(makeRequest({ hostname: FW_ID, myip: "10.0.0.1" }), env);

    expect(fn).not.toHaveBeenCalled();
  });

  it("hands the ping to ctx.waitUntil when an execution context is provided", async () => {
    mockFetch();
    const waitUntil = vi.fn();
    const ctx = { waitUntil, passThroughOnException: vi.fn() } as unknown as ExecutionContext;

    await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }), BOTH, ctx);

    expect(waitUntil).toHaveBeenCalledTimes(1);
    await waitUntil.mock.calls[0][0];
  });

  describe("HEARTBEAT_TARGETS", () => {
    const SEA_OK = "https://kuma.example/api/push/sea?status=up";
    const SEA_FAIL = "https://kuma.example/api/push/sea?status=down";
    const targets = (value: unknown) => ({
      ...BOTH,
      HEARTBEAT_TARGETS: typeof value === "string" ? value : JSON.stringify(value),
    });

    it("pings a listed target's own URLs, by the provider's canonical name", async () => {
      const env = targets({ [`digitalocean:${FW_ID}`]: { url: SEA_OK, fail_url: SEA_FAIL } });

      // The client sends the alias "do"; the entry is keyed "digitalocean", and
      // the summary names it so too.
      const ok = mockFetch();
      await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }, "do"), env);
      expect(heartbeatCalls(ok).map(([url]) => url)).toEqual([SEA_OK]);
      expect((heartbeatCalls(ok)[0] as any)[1].body).toBe(
        `Updated digitalocean firewall "${FW_ID}" with IP 1.2.3.4`
      );

      const failed = mockFetch(500);
      await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }, "digitalocean"), env);
      expect(heartbeatCalls(failed).map(([url]) => url)).toEqual([SEA_FAIL]);
    });

    it("reports a refused token as a listed target's failure", async () => {
      const fn = mockFetch(401);
      const env = targets({ [`digitalocean:${FW_ID}`]: { url: SEA_OK, fail_url: SEA_FAIL } });
      const resp = await handler.fetch(
        makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }, "do", "expired-token"),
        env
      );
      expect(resp.status).toBe(401);
      const calls = heartbeatCalls(fn);
      expect(calls.map(([url]) => url)).toEqual([SEA_FAIL]);
      const body = (calls[0] as any)[1].body as string;
      expect(body).toContain("AuthError");
      expect(body).not.toContain("expired-token");
    });

    it("sends nothing for a refused token on a target it does not list", async () => {
      const fn = mockFetch(401);
      const env = targets({ "digitalocean:other-firewall": { url: SEA_OK, fail_url: SEA_FAIL } });
      await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }, "do", "guess"), env);
      expect(heartbeatCalls(fn)).toHaveLength(0);
    });

    it("uses the defaults for a target it does not list", async () => {
      const fn = mockFetch();
      const env = targets({ "digitalocean:other-firewall": { url: SEA_OK, fail_url: SEA_FAIL } });
      await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }), env);
      expect(heartbeatCalls(fn).map(([url]) => url)).toEqual([OK_URL]);
    });

    it("sends nothing for an outcome a listed target leaves out, never the defaults", async () => {
      const fn = mockFetch(500);
      const env = targets({ [`digitalocean:${FW_ID}`]: { url: SEA_OK } });
      await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }), env);
      expect(heartbeatCalls(fn)).toHaveLength(0);
    });

    it("ignores a hostname that names an object's own properties", async () => {
      const fn = mockFetch(500);
      const env = targets({});
      // Not a firewall, but it must not reach Object.prototype either.
      await handler.fetch(makeRequest({ hostname: "__proto__", myip: "1.2.3.4" }), env);
      expect(heartbeatCalls(fn).map(([url]) => url)).toEqual([FAIL_URL]);
    });

    it.each([
      ["not JSON", "{not json"],
      ["an array", "[]"],
      ["an entry that is not an object", JSON.stringify({ "digitalocean:x": "https://kuma.example/x" })],
      ["an unknown key", JSON.stringify({ [`digitalocean:${FW_ID}`]: { ok: SEA_OK } })],
      ["a URL that is not a string", JSON.stringify({ [`digitalocean:${FW_ID}`]: { url: 1 } })],
    ])("falls back to the defaults, without logging the value, when it is %s", async (_, value) => {
      const fn = mockFetch();
      const error = vi.spyOn(console, "error").mockImplementation(() => {});
      await handler.fetch(makeRequest({ hostname: FW_ID, myip: "1.2.3.4" }), targets(value));
      expect(heartbeatCalls(fn).map(([url]) => url)).toEqual([OK_URL]);
      const logged = error.mock.calls.flat().join(" ");
      expect(logged).toContain("HEARTBEAT_TARGETS");
      expect(logged).not.toContain("kuma.example");
    });
  });

  it("caps the summary it sends, saying it was cut", async () => {
    const fn = vi.fn(() => Promise.resolve({ ok: true, status: 200 }));
    vi.stubGlobal("fetch", fn);
    await sendHeartbeat(OK_URL, "x".repeat(5_000));
    const body = (fn.mock.calls[0] as any)[1].body as string;
    expect(body).toHaveLength(MAX_SUMMARY_LENGTH);
    expect(body.endsWith("(truncated)")).toBe(true);
    expect(capSummary("short")).toBe("short");
    expect(capSummary("y".repeat(MAX_SUMMARY_LENGTH))).toHaveLength(MAX_SUMMARY_LENGTH);
  });

  it("never throws when the ping itself fails", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new Error("network down"))));
    await expect(sendHeartbeat(OK_URL, "ok")).resolves.toBeUndefined();
  });
});
