/**
 * EdgeGTM — first-party cookie cleansing.
 *
 * Safari's Intelligent Tracking Prevention (ITP) caps the lifetime of any
 * cookie written by client-side JavaScript (`document.cookie`) to **7 days**,
 * and to **24 hours** when the visitor arrived via a link decorated with
 * tracking parameters from a classified domain. Firefox and Brave apply
 * similar policies. The result: returning visitors look "new", attribution
 * windows collapse, and measurement degrades.
 *
 * The escape hatch ITP explicitly leaves open is the **`Set-Cookie` response
 * header**: cookies written by a *server* on the *same registrable domain*
 * (a genuine first party) are honored for their full declared lifetime.
 *
 * Because this Worker runs on YOUR domain (e.g. `sgtm.example.com`) and proxies
 * to the sGTM container, it sits in exactly the right place to intercept every
 * upstream `Set-Cookie` and rewrite it into a robust first-party cookie:
 *
 *   - `Domain`     → pinned to your registrable domain (e.g. `.example.com`)
 *   - `Max-Age`    → extended to the configured lifetime (default 400 days)
 *   - `Expires`    → kept consistent with `Max-Age`
 *   - `SameSite`   → `Lax`   (sent on top-level navigations; safe default)
 *   - `Secure`     → forced  (required by modern browsers for `SameSite`)
 *   - `HttpOnly`   → forced  (shields the cookie from `document.cookie`/XSS)
 *   - `Path`       → `/`     (cookie available across the whole first party)
 *
 * The functions below are pure and dependency-free so they are trivially
 * unit-testable and safe to run inside the Workers isolate.
 */

import type { ParsedCookie, RuntimeConfig } from "./types";

/**
 * Cookies that carry server-side identity/first-party state. These are the
 * ones whose lifetime we actively *extend* to the configured maximum so that
 * returning visitors are recognized well beyond ITP's 7-day client-side cap.
 *
 * Matched case-insensitively as a prefix so vendor-suffixed variants
 * (e.g. `FPID_<streamId>`, `_ga_XXXX`) are covered.
 */
const IDENTITY_COOKIE_PREFIXES: readonly string[] = [
  "fpid", // Google sGTM First-Party Identifier
  "fplc", // Google sGTM First-Party Linker Cookie
  "_ga", // GA4 client id (and `_ga_<container>` session cookies)
  "_gcl", // Google Ads click identifiers (gclid/wbraid/gbraid)
  "_gid", // legacy GA session id
  "ar_debug", // GA debug
  "fpgclaw", // Google Ads first-party aw
  "fpgclgb", // Google Ads first-party gb
];

/**
 * Split a value that may contain multiple comma-joined `Set-Cookie` headers
 * back into individual cookie strings.
 *
 * Per RFC 6265 a `Set-Cookie` header must never be folded, but some runtimes
 * and `Headers.get()` join multiple values with ", ". The naive `split(",")`
 * is wrong because the `Expires` attribute itself contains a comma
 * (`Expires=Wed, 09 Jun 2027 ...`). This splitter only breaks on a comma that
 * is followed by a `token=` pair (the start of a new cookie), leaving date
 * commas intact.
 *
 * Prefer {@link getSetCookieHeaders} (which uses the standard `getSetCookie()`
 * API) and fall back to this only when that API is unavailable.
 */
export function splitSetCookieHeader(headerValue: string): string[] {
  const result: string[] = [];
  let start = 0;
  const len = headerValue.length;

  for (let i = 0; i < len; i++) {
    if (headerValue[i] !== ",") {
      continue;
    }

    // Look ahead past optional whitespace for a `token=` that signals the
    // beginning of the next cookie (rather than a comma inside `Expires`).
    let j = i + 1;
    while (j < len && (headerValue[j] === " " || headerValue[j] === "\t")) {
      j++;
    }

    let k = j;
    while (k < len) {
      const c = headerValue.charCodeAt(k);
      const isTokenChar =
        (c >= 0x41 && c <= 0x5a) || // A-Z
        (c >= 0x61 && c <= 0x7a) || // a-z
        (c >= 0x30 && c <= 0x39) || // 0-9
        c === 0x21 || // !
        c === 0x23 || // #
        c === 0x24 || // $
        c === 0x25 || // %
        c === 0x26 || // &
        c === 0x27 || // '
        c === 0x2a || // *
        c === 0x2b || // +
        c === 0x2d || // -
        c === 0x2e || // .
        c === 0x5e || // ^
        c === 0x5f || // _
        c === 0x60 || // `
        c === 0x7c || // |
        c === 0x7e; // ~
      if (!isTokenChar) {
        break;
      }
      k++;
    }

    if (k > j && k < len && headerValue[k] === "=") {
      // Found `,<token>=` — this comma starts a new cookie.
      result.push(headerValue.slice(start, i).trim());
      start = j;
    }
  }

  const tail = headerValue.slice(start).trim();
  if (tail.length > 0) {
    result.push(tail);
  }
  return result;
}

/**
 * Extract every individual `Set-Cookie` string from a response's headers,
 * preferring the standards-based `Headers.getSetCookie()` (Cloudflare Workers
 * supports it) and falling back to splitting a joined header value.
 */
export function getSetCookieHeaders(headers: Headers): string[] {
  // `getSetCookie` is the correct, unambiguous API and is available in the
  // Workers runtime. Guard defensively for older/edge runtimes.
  const maybeGetSetCookie = (
    headers as Headers & { getSetCookie?: () => string[] }
  ).getSetCookie;

  if (typeof maybeGetSetCookie === "function") {
    const values = maybeGetSetCookie.call(headers);
    if (Array.isArray(values)) {
      return values;
    }
  }

  const joined = headers.get("set-cookie");
  if (joined === null || joined.length === 0) {
    return [];
  }
  return splitSetCookieHeader(joined);
}

/**
 * Parse a single raw `Set-Cookie` string into a {@link ParsedCookie}.
 * Returns `null` for a malformed header that has no `name=value` pair.
 */
export function parseSetCookie(raw: string): ParsedCookie | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }

  const parts = trimmed.split(";");
  const nameValue = parts[0] ?? "";
  const eqIndex = nameValue.indexOf("=");
  if (eqIndex <= 0) {
    // No name, or leading "=value" — not a usable cookie.
    return null;
  }

  const name = nameValue.slice(0, eqIndex).trim();
  const value = nameValue.slice(eqIndex + 1).trim();
  if (name.length === 0) {
    return null;
  }

  const attributes = new Map<string, string | true>();
  for (let i = 1; i < parts.length; i++) {
    const attr = parts[i];
    if (attr === undefined) {
      continue;
    }
    const segment = attr.trim();
    if (segment.length === 0) {
      continue;
    }
    const attrEq = segment.indexOf("=");
    if (attrEq === -1) {
      // Flag attribute (Secure, HttpOnly, ...).
      attributes.set(segment.toLowerCase(), true);
    } else {
      const attrName = segment.slice(0, attrEq).trim().toLowerCase();
      const attrValue = segment.slice(attrEq + 1).trim();
      if (attrName.length > 0) {
        attributes.set(attrName, attrValue);
      }
    }
  }

  return { name, value, attributes };
}

/**
 * Whether a cookie name is one of the long-lived identity cookies whose
 * lifetime we forcibly extend to the configured maximum.
 */
export function isIdentityCookie(name: string): boolean {
  const lower = name.toLowerCase();
  for (const prefix of IDENTITY_COOKIE_PREFIXES) {
    if (lower === prefix || lower.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

/**
 * Format an absolute `Expires` date string (RFC 7231 IMF-fixdate / GMT) for a
 * cookie that should live `maxAgeSeconds` from now.
 */
function formatExpires(now: number, maxAgeSeconds: number): string {
  return new Date(now + maxAgeSeconds * 1000).toUTCString();
}

/**
 * Read the existing `Max-Age` (preferred) or `Expires` from a parsed cookie
 * and return its remaining lifetime in seconds, or `null` if neither is set or
 * both are unparseable.
 */
function readUpstreamLifetime(
  cookie: ParsedCookie,
  now: number,
): number | null {
  const maxAge = cookie.attributes.get("max-age");
  if (typeof maxAge === "string") {
    const parsed = Number.parseInt(maxAge, 10);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }

  const expires = cookie.attributes.get("expires");
  if (typeof expires === "string") {
    const ts = Date.parse(expires);
    if (Number.isFinite(ts)) {
      return Math.round((ts - now) / 1000);
    }
  }

  return null;
}

/**
 * Rewrite a single parsed cookie into a hardened first-party cookie and
 * serialize it back to a `Set-Cookie` string.
 *
 * Rules applied:
 *   - Identity cookies have their lifetime extended to at least
 *     `config.cookieMaxAgeSeconds`; other cookies keep their upstream lifetime
 *     (defaulting to the configured max when the upstream left it as a
 *     session cookie, so a proxied session cookie is not silently dropped).
 *   - `Domain` is pinned to `config.cookieDomain` when configured. A `__Host-`
 *     prefixed cookie is left domain-less per the cookie-prefix spec.
 *   - `Path` defaults to `/`.
 *   - `SameSite=Lax`, `Secure`, and `HttpOnly` are enforced.
 *   - A deletion cookie (Max-Age<=0 or past Expires) is passed through
 *     untouched so the upstream can still clear cookies.
 *
 * @param cookie  The parsed upstream cookie.
 * @param config  Validated runtime configuration.
 * @param now     Current epoch milliseconds (injectable for testing).
 */
export function rewriteCookie(
  cookie: ParsedCookie,
  config: RuntimeConfig,
  now: number,
): string {
  const upstreamLifetime = readUpstreamLifetime(cookie, now);

  // Respect explicit deletions — never resurrect a cookie the upstream is
  // trying to clear.
  const isDeletion = upstreamLifetime !== null && upstreamLifetime <= 0;
  if (isDeletion) {
    return serializeCookie(cookie.name, cookie.value, cookie.attributes);
  }

  // Decide the final lifetime.
  let lifetime: number;
  if (isIdentityCookie(cookie.name)) {
    // Extend identity cookies to at least the configured maximum.
    lifetime = Math.max(config.cookieMaxAgeSeconds, upstreamLifetime ?? 0);
  } else if (upstreamLifetime !== null) {
    // Honor the upstream lifetime for non-identity cookies.
    lifetime = upstreamLifetime;
  } else {
    // Upstream set a session cookie; pin it to the configured max so it
    // survives the proxy hop as a durable first-party cookie.
    lifetime = config.cookieMaxAgeSeconds;
  }

  // Build the final, normalized attribute set.
  const attrs = new Map<string, string | true>();

  // Preserve any upstream attributes we do not explicitly manage (e.g.
  // `Priority`, `Partitioned`) so future browser features keep working.
  for (const [key, val] of cookie.attributes) {
    if (
      key === "max-age" ||
      key === "expires" ||
      key === "domain" ||
      key === "path" ||
      key === "samesite" ||
      key === "secure" ||
      key === "httponly"
    ) {
      continue;
    }
    attrs.set(key, val);
  }

  // Lifetime.
  attrs.set("max-age", String(lifetime));
  attrs.set("expires", formatExpires(now, lifetime));

  // Domain — honor `__Host-` prefix (must be domain-less + Path=/).
  const isHostPrefixed = cookie.name
    .toLowerCase()
    .startsWith("__host-");
  if (!isHostPrefixed && config.cookieDomain !== null) {
    attrs.set("domain", config.cookieDomain);
  }

  // Path.
  attrs.set("path", "/");

  // Hardening — these three are the heart of the ITP / first-party fix.
  attrs.set("samesite", "Lax");
  attrs.set("secure", true);
  attrs.set("httponly", true);

  return serializeCookie(cookie.name, cookie.value, attrs);
}

/**
 * Serialize a cookie name/value and its normalized attribute map back into a
 * valid `Set-Cookie` header string with canonical attribute casing.
 */
export function serializeCookie(
  name: string,
  value: string,
  attributes: Map<string, string | true>,
): string {
  const segments: string[] = [`${name}=${value}`];

  // Canonical attribute display names.
  const displayNames: Record<string, string> = {
    "max-age": "Max-Age",
    expires: "Expires",
    domain: "Domain",
    path: "Path",
    samesite: "SameSite",
    secure: "Secure",
    httponly: "HttpOnly",
    priority: "Priority",
    partitioned: "Partitioned",
  };

  // Emit attributes in a deterministic, spec-friendly order.
  const order = [
    "expires",
    "max-age",
    "domain",
    "path",
    "samesite",
    "secure",
    "httponly",
    "priority",
    "partitioned",
  ];

  const emitted = new Set<string>();

  const emit = (key: string): void => {
    if (!attributes.has(key) || emitted.has(key)) {
      return;
    }
    emitted.add(key);
    const val = attributes.get(key);
    const display = displayNames[key] ?? key;
    if (val === true) {
      segments.push(display);
    } else if (typeof val === "string") {
      segments.push(`${display}=${val}`);
    }
  };

  for (const key of order) {
    emit(key);
  }
  // Emit any remaining unknown attributes we preserved.
  for (const key of attributes.keys()) {
    emit(key);
  }

  return segments.join("; ");
}

/**
 * Take an upstream response's headers, rewrite every `Set-Cookie` into a
 * hardened first-party cookie, and return the resulting list of cookie
 * strings. Malformed cookies are dropped (and the caller may log the count).
 *
 * This function does not mutate the input `Headers`; the caller is responsible
 * for installing the returned cookies on the outgoing response.
 */
export function rewriteSetCookies(
  upstreamHeaders: Headers,
  config: RuntimeConfig,
  now: number,
): string[] {
  const rawCookies = getSetCookieHeaders(upstreamHeaders);
  const rewritten: string[] = [];

  for (const raw of rawCookies) {
    const parsed = parseSetCookie(raw);
    if (parsed === null) {
      continue;
    }
    rewritten.push(rewriteCookie(parsed, config, now));
  }

  return rewritten;
}
