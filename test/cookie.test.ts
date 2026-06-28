import { describe, it, expect } from "vitest";
import {
  splitSetCookieHeader,
  parseSetCookie,
  isIdentityCookie,
  rewriteCookie,
  serializeCookie,
  rewriteSetCookies,
  getSetCookieHeaders,
} from "../src/cookie";
import type { RuntimeConfig } from "../src/types";

/** A fixed clock so Expires/Max-Age assertions are deterministic. */
const NOW = Date.UTC(2026, 5, 28, 12, 0, 0); // 2026-06-28T12:00:00Z

/** Build a RuntimeConfig with sensible defaults for cookie tests. */
function makeConfig(overrides: Partial<RuntimeConfig> = {}): RuntimeConfig {
  return {
    upstream: new URL("https://sgtm.example.com"),
    previewHeader: null,
    cookieDomain: ".example.com",
    cookieMaxAgeSeconds: 400 * 86_400,
    proxyPaths: ["/g/collect"],
    forwardClientIp: true,
    logLevel: "error",
    ...overrides,
  };
}

/** Parse a serialized Set-Cookie back into a lookup of attributes. */
function attrsOf(setCookie: string): Map<string, string | true> {
  const parsed = parseSetCookie(setCookie);
  if (parsed === null) {
    throw new Error(`unparseable cookie: ${setCookie}`);
  }
  return parsed.attributes;
}

describe("splitSetCookieHeader", () => {
  it("splits multiple cookies joined by comma", () => {
    const joined = "FPID=abc; Path=/, FPLC=xyz; Path=/";
    expect(splitSetCookieHeader(joined)).toEqual([
      "FPID=abc; Path=/",
      "FPLC=xyz; Path=/",
    ]);
  });

  it("does NOT split on the comma inside an Expires date", () => {
    const joined =
      "FPID=abc; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Path=/, _ga=1; Path=/";
    expect(splitSetCookieHeader(joined)).toEqual([
      "FPID=abc; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Path=/",
      "_ga=1; Path=/",
    ]);
  });

  it("returns a single element for one cookie", () => {
    expect(splitSetCookieHeader("a=b; Path=/")).toEqual(["a=b; Path=/"]);
  });

  it("handles an empty string", () => {
    expect(splitSetCookieHeader("")).toEqual([]);
  });
});

describe("parseSetCookie", () => {
  it("parses name, value, and attributes", () => {
    const parsed = parseSetCookie(
      "FPID=value123; Domain=old.example.com; Path=/; Max-Age=600; Secure; HttpOnly",
    );
    expect(parsed).not.toBeNull();
    expect(parsed?.name).toBe("FPID");
    expect(parsed?.value).toBe("value123");
    expect(parsed?.attributes.get("domain")).toBe("old.example.com");
    expect(parsed?.attributes.get("max-age")).toBe("600");
    expect(parsed?.attributes.get("secure")).toBe(true);
    expect(parsed?.attributes.get("httponly")).toBe(true);
  });

  it("returns null for a header with no name", () => {
    expect(parseSetCookie("=justvalue")).toBeNull();
  });

  it("returns null for an empty header", () => {
    expect(parseSetCookie("   ")).toBeNull();
  });

  it("preserves a value containing '='", () => {
    const parsed = parseSetCookie("token=a=b=c; Path=/");
    expect(parsed?.value).toBe("a=b=c");
  });
});

describe("isIdentityCookie", () => {
  it("matches known identity cookies case-insensitively", () => {
    expect(isIdentityCookie("FPID")).toBe(true);
    expect(isIdentityCookie("fpid")).toBe(true);
    expect(isIdentityCookie("FPLC")).toBe(true);
    expect(isIdentityCookie("_ga")).toBe(true);
    expect(isIdentityCookie("_ga_ABC123")).toBe(true);
    expect(isIdentityCookie("_gcl_au")).toBe(true);
  });

  it("does not match unrelated cookies", () => {
    expect(isIdentityCookie("session")).toBe(false);
    expect(isIdentityCookie("csrf")).toBe(false);
  });
});

describe("rewriteCookie — the ITP / first-party hardening", () => {
  it("extends identity cookies to the configured max and hardens them", () => {
    const config = makeConfig();
    const parsed = parseSetCookie("FPID=abc; Path=/; Max-Age=600");
    const out = rewriteCookie(parsed!, config, NOW);
    const attrs = attrsOf(out);

    expect(attrs.get("max-age")).toBe(String(400 * 86_400));
    expect(attrs.get("domain")).toBe(".example.com");
    expect(attrs.get("path")).toBe("/");
    expect(attrs.get("samesite")).toBe("Lax");
    expect(attrs.get("secure")).toBe(true);
    expect(attrs.get("httponly")).toBe(true);
    // Expires must be consistent with Max-Age.
    const expires = attrs.get("expires");
    expect(typeof expires).toBe("string");
    expect(Date.parse(expires as string)).toBe(NOW + 400 * 86_400 * 1000);
  });

  it("forces Secure+HttpOnly even when the upstream omitted them", () => {
    const config = makeConfig();
    const parsed = parseSetCookie("FPID=abc; SameSite=None");
    const attrs = attrsOf(rewriteCookie(parsed!, config, NOW));
    expect(attrs.get("secure")).toBe(true);
    expect(attrs.get("httponly")).toBe(true);
    expect(attrs.get("samesite")).toBe("Lax");
  });

  it("pins a session (no-expiry) cookie to the configured max", () => {
    const config = makeConfig();
    const parsed = parseSetCookie("FPID=abc"); // session cookie
    const attrs = attrsOf(rewriteCookie(parsed!, config, NOW));
    expect(attrs.get("max-age")).toBe(String(400 * 86_400));
  });

  it("honors upstream lifetime for non-identity cookies", () => {
    const config = makeConfig();
    const parsed = parseSetCookie("prefs=dark; Max-Age=3600");
    const attrs = attrsOf(rewriteCookie(parsed!, config, NOW));
    expect(attrs.get("max-age")).toBe("3600");
  });

  it("passes a deletion cookie through untouched (does not resurrect it)", () => {
    const config = makeConfig();
    const parsed = parseSetCookie("FPID=; Max-Age=0");
    const attrs = attrsOf(rewriteCookie(parsed!, config, NOW));
    expect(attrs.get("max-age")).toBe("0");
    // Must NOT be re-extended to 400 days.
    expect(attrs.get("max-age")).not.toBe(String(400 * 86_400));
  });

  it("does not set Domain on a __Host- prefixed cookie", () => {
    const config = makeConfig();
    const parsed = parseSetCookie("__Host-id=abc; Path=/");
    const attrs = attrsOf(rewriteCookie(parsed!, config, NOW));
    expect(attrs.has("domain")).toBe(false);
    expect(attrs.get("path")).toBe("/");
    expect(attrs.get("secure")).toBe(true);
  });

  it("omits Domain entirely when cookieDomain is null", () => {
    const config = makeConfig({ cookieDomain: null });
    const parsed = parseSetCookie("FPID=abc");
    const attrs = attrsOf(rewriteCookie(parsed!, config, NOW));
    expect(attrs.has("domain")).toBe(false);
  });

  it("preserves unmanaged attributes like Priority", () => {
    const config = makeConfig();
    const parsed = parseSetCookie("FPID=abc; Priority=High");
    const attrs = attrsOf(rewriteCookie(parsed!, config, NOW));
    expect(attrs.get("priority")).toBe("High");
  });
});

describe("serializeCookie", () => {
  it("emits attributes in canonical casing and order", () => {
    const attrs = new Map<string, string | true>([
      ["max-age", "100"],
      ["domain", ".example.com"],
      ["path", "/"],
      ["samesite", "Lax"],
      ["secure", true],
      ["httponly", true],
    ]);
    const out = serializeCookie("FPID", "abc", attrs);
    expect(out).toContain("FPID=abc");
    expect(out).toContain("Max-Age=100");
    expect(out).toContain("Domain=.example.com");
    expect(out).toContain("Path=/");
    expect(out).toContain("SameSite=Lax");
    expect(out).toContain("Secure");
    expect(out).toContain("HttpOnly");
    // name=value must come first.
    expect(out.startsWith("FPID=abc")).toBe(true);
  });
});

describe("getSetCookieHeaders + rewriteSetCookies (integration)", () => {
  it("reads multiple Set-Cookie headers via the standard API", () => {
    const headers = new Headers();
    headers.append("set-cookie", "FPID=abc; Path=/");
    headers.append("set-cookie", "FPLC=xyz; Path=/");
    const list = getSetCookieHeaders(headers);
    expect(list.length).toBe(2);
  });

  it("rewrites every cookie in a response's headers", () => {
    const config = makeConfig();
    const headers = new Headers();
    headers.append("set-cookie", "FPID=abc; Path=/; Max-Age=600");
    headers.append("set-cookie", "FPLC=xyz; Path=/");

    const rewritten = rewriteSetCookies(headers, config, NOW);
    expect(rewritten.length).toBe(2);
    for (const c of rewritten) {
      const attrs = attrsOf(c);
      expect(attrs.get("samesite")).toBe("Lax");
      expect(attrs.get("secure")).toBe(true);
      expect(attrs.get("httponly")).toBe(true);
      expect(attrs.get("domain")).toBe(".example.com");
    }
  });

  it("drops malformed cookies", () => {
    const config = makeConfig();
    const headers = new Headers();
    headers.append("set-cookie", "=broken");
    headers.append("set-cookie", "FPID=ok");
    const rewritten = rewriteSetCookies(headers, config, NOW);
    expect(rewritten.length).toBe(1);
    expect(rewritten[0]?.startsWith("FPID=ok")).toBe(true);
  });
});
