import { describe, it, expect, vi, afterEach } from "vitest";
import worker, { parseConfig, isProxyPath } from "../src/index";
import type { Env } from "../src/types";

/** A minimal valid environment. */
function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    GTM_CONTAINER_URL: "https://sgtm.example.com",
    COOKIE_DOMAIN: ".example.com",
    COOKIE_MAX_AGE_DAYS: "400",
    GTM_PREVIEW_HEADER: "",
    EXTRA_PROXY_PATHS: "",
    FORWARD_CLIENT_IP: "true",
    LOG_LEVEL: "error",
    ...overrides,
  };
}

/** A no-op ExecutionContext stub. */
const ctx = {
  waitUntil: (_p: Promise<unknown>): void => {
    void _p;
  },
  passThroughOnException: (): void => {},
} as unknown as ExecutionContext;

afterEach(() => {
  vi.restoreAllMocks();
});

describe("parseConfig", () => {
  it("parses a valid environment", () => {
    const config = parseConfig(makeEnv());
    expect(config.upstream.host).toBe("sgtm.example.com");
    expect(config.cookieDomain).toBe(".example.com");
    expect(config.cookieMaxAgeSeconds).toBe(400 * 86_400);
    expect(config.forwardClientIp).toBe(true);
    expect(config.previewHeader).toBeNull();
  });

  it("adds a leading dot to a bare cookie domain", () => {
    const config = parseConfig(makeEnv({ COOKIE_DOMAIN: "example.com" }));
    expect(config.cookieDomain).toBe(".example.com");
  });

  it("throws when GTM_CONTAINER_URL is missing", () => {
    expect(() => parseConfig(makeEnv({ GTM_CONTAINER_URL: "" }))).toThrow(
      /GTM_CONTAINER_URL/,
    );
  });

  it("throws on a non-URL GTM_CONTAINER_URL", () => {
    expect(() =>
      parseConfig(makeEnv({ GTM_CONTAINER_URL: "not a url" })),
    ).toThrow(/valid absolute URL/);
  });

  it("falls back to 400 days for an invalid COOKIE_MAX_AGE_DAYS", () => {
    const config = parseConfig(makeEnv({ COOKIE_MAX_AGE_DAYS: "abc" }));
    expect(config.cookieMaxAgeSeconds).toBe(400 * 86_400);
  });

  it("merges EXTRA_PROXY_PATHS with the defaults", () => {
    const config = parseConfig(makeEnv({ EXTRA_PROXY_PATHS: "/custom,/x" }));
    expect(config.proxyPaths).toContain("/custom");
    expect(config.proxyPaths).toContain("/x");
    expect(config.proxyPaths).toContain("/g/collect");
  });

  it("disables IP forwarding when FORWARD_CLIENT_IP=false", () => {
    const config = parseConfig(makeEnv({ FORWARD_CLIENT_IP: "false" }));
    expect(config.forwardClientIp).toBe(false);
  });
});

describe("isProxyPath", () => {
  const paths = ["/g/collect", "/gtm.js", "/gtag/js"];
  it("matches exact and prefixed paths", () => {
    expect(isProxyPath("/g/collect", paths)).toBe(true);
    expect(isProxyPath("/g/collect?v=2&tid=G-X", paths.map((p) => p))).toBe(
      true,
    );
    expect(isProxyPath("/gtag/js", paths)).toBe(true);
  });
  it("rejects unknown paths", () => {
    expect(isProxyPath("/admin", paths)).toBe(false);
    expect(isProxyPath("/", paths)).toBe(false);
  });
});

describe("worker.fetch — proxy behavior", () => {
  it("returns 500 when misconfigured", async () => {
    const res = await worker.fetch(
      new Request("https://sgtm.example.com/g/collect"),
      makeEnv({ GTM_CONTAINER_URL: "" }),
      ctx,
    );
    expect(res.status).toBe(500);
  });

  it("returns 404 for a non-proxied path", async () => {
    const res = await worker.fetch(
      new Request("https://sgtm.example.com/secret"),
      makeEnv(),
      ctx,
    );
    expect(res.status).toBe(404);
  });

  it("serves the built-in health endpoint without proxying", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const res = await worker.fetch(
      new Request("https://sgtm.example.com/__edgegtm/health"),
      makeEnv(),
      ctx,
    );
    expect(res.status).toBe(200);
    expect(fetchSpy).not.toHaveBeenCalled();
    const body = (await res.json()) as { status: string; upstream: string };
    expect(body.status).toBe("ok");
    expect(body.upstream).toBe("sgtm.example.com");
  });

  it("rejects disallowed methods with 405", async () => {
    const res = await worker.fetch(
      new Request("https://sgtm.example.com/g/collect", { method: "DELETE" }),
      makeEnv(),
      ctx,
    );
    expect(res.status).toBe(405);
    expect(res.headers.get("allow")).toContain("POST");
  });

  it("proxies to the upstream and rewrites Set-Cookie to first-party", async () => {
    const upstreamHeaders = new Headers({ "content-type": "image/gif" });
    upstreamHeaders.append("set-cookie", "FPID=server123; Path=/; Max-Age=600");
    upstreamHeaders.append("set-cookie", "FPLC=linker; Path=/");

    let captured: Request | null = null;
    vi.spyOn(globalThis, "fetch").mockImplementation(
      async (input: RequestInfo | URL): Promise<Response> => {
        captured = input as Request;
        return new Response("GIF89a", {
          status: 200,
          headers: upstreamHeaders,
        });
      },
    );

    const incoming = new Request(
      "https://sgtm.example.com/g/collect?v=2&tid=G-XYZ&en=page_view",
      {
        method: "GET",
        headers: {
          "cf-connecting-ip": "203.0.113.7",
          "cf-ipcountry": "JP",
          "user-agent": "test-agent",
          cookie: "FPID=server123",
        },
      },
    );

    const res = await worker.fetch(incoming, makeEnv(), ctx);

    // Response is proxied successfully and marked by the edge.
    expect(res.status).toBe(200);
    expect(res.headers.get("x-edge-gtm")).toBe("1");
    expect(res.headers.get("cache-control")).toContain("no-store");

    // Cookies are rewritten to durable first-party cookies.
    const cookies = res.headers.getSetCookie();
    expect(cookies.length).toBe(2);
    const fpid = cookies.find((c) => c.startsWith("FPID="));
    expect(fpid).toBeDefined();
    expect(fpid).toContain("Domain=.example.com");
    expect(fpid).toContain("SameSite=Lax");
    expect(fpid).toContain("Secure");
    expect(fpid).toContain("HttpOnly");
    expect(fpid).toContain(`Max-Age=${400 * 86_400}`);

    // Upstream request was correctly built and sanitized.
    expect(captured).not.toBeNull();
    const req = captured as unknown as Request;
    const sentUrl = new URL(req.url);
    expect(sentUrl.host).toBe("sgtm.example.com");
    expect(sentUrl.pathname).toBe("/g/collect");
    expect(sentUrl.searchParams.get("tid")).toBe("G-XYZ");
    // CF-internal header stripped, client IP forwarded as XFF.
    expect(req.headers.get("cf-connecting-ip")).toBeNull();
    expect(req.headers.get("x-forwarded-for")).toContain("203.0.113.7");
    expect(req.headers.get("x-geo-country")).toBe("JP");
    expect(req.headers.get("user-agent")).toBe("test-agent");
  });

  it("injects the preview header when configured", async () => {
    let captured: Request | null = null;
    vi.spyOn(globalThis, "fetch").mockImplementation(
      async (input: RequestInfo | URL): Promise<Response> => {
        captured = input as Request;
        return new Response("ok", { status: 200 });
      },
    );

    await worker.fetch(
      new Request("https://sgtm.example.com/g/collect"),
      makeEnv({ GTM_PREVIEW_HEADER: "ZW52LXByZXZpZXc=" }),
      ctx,
    );

    const req = captured as unknown as Request;
    expect(req.headers.get("x-gtm-server-preview")).toBe("ZW52LXByZXZpZXc=");
  });

  it("does not forward the client IP when disabled", async () => {
    let captured: Request | null = null;
    vi.spyOn(globalThis, "fetch").mockImplementation(
      async (input: RequestInfo | URL): Promise<Response> => {
        captured = input as Request;
        return new Response("ok", { status: 200 });
      },
    );

    await worker.fetch(
      new Request("https://sgtm.example.com/g/collect", {
        headers: { "cf-connecting-ip": "203.0.113.7" },
      }),
      makeEnv({ FORWARD_CLIENT_IP: "false" }),
      ctx,
    );

    const req = captured as unknown as Request;
    expect(req.headers.get("x-forwarded-for")).toBeNull();
  });

  it("maps an upstream network failure to 502", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(
      new Error("ECONNREFUSED"),
    );
    const res = await worker.fetch(
      new Request("https://sgtm.example.com/g/collect"),
      makeEnv(),
      ctx,
    );
    expect(res.status).toBe(502);
  });
});
