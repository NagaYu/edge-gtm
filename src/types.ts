/**
 * EdgeGTM — shared type definitions.
 *
 * Everything that crosses the boundary between Cloudflare's runtime, the
 * Worker, and the upstream server-side GTM container is described here so the
 * rest of the codebase can stay fully `strict`-typed with no `any`.
 */

/**
 * Environment bindings injected by Wrangler (see `wrangler.toml [vars]`).
 *
 * All values arrive as strings because `[vars]` and secrets are always
 * stringly-typed in the Workers runtime. Parsing/validation happens once in
 * {@link parseConfig} so the rest of the code works with rich, validated types.
 */
export interface Env {
  /** Upstream sGTM origin, scheme + host only, no trailing slash. */
  GTM_CONTAINER_URL: string;
  /** Value for the `X-Gtm-Server-Preview` header (empty string disables it). */
  GTM_PREVIEW_HEADER?: string;
  /** Registrable cookie domain, e.g. ".example.com". */
  COOKIE_DOMAIN?: string;
  /** Default identity-cookie lifetime in days, as a string integer. */
  COOKIE_MAX_AGE_DAYS?: string;
  /** Comma-separated extra path prefixes to treat as sGTM endpoints. */
  EXTRA_PROXY_PATHS?: string;
  /** "true" | "false" — forward the original client IP upstream. */
  FORWARD_CLIENT_IP?: string;
  /** Structured-log verbosity. */
  LOG_LEVEL?: string;
}

/** Supported log levels, ordered by increasing severity. */
export type LogLevel = "debug" | "info" | "warn" | "error";

/**
 * Validated, strongly-typed runtime configuration derived from {@link Env}.
 * Produced once per request by {@link parseConfig} in `index.ts`.
 */
export interface RuntimeConfig {
  /** Parsed upstream origin (validated `URL`). */
  readonly upstream: URL;
  /** Preview header value, or `null` when disabled. */
  readonly previewHeader: string | null;
  /** Normalized cookie domain (with leading dot), or `null` to omit. */
  readonly cookieDomain: string | null;
  /** Identity-cookie lifetime in seconds. */
  readonly cookieMaxAgeSeconds: number;
  /** Full set of path prefixes that should be proxied to sGTM. */
  readonly proxyPaths: readonly string[];
  /** Whether to forward the original client IP upstream. */
  readonly forwardClientIp: boolean;
  /** Active log level. */
  readonly logLevel: LogLevel;
}

/**
 * Request headers that must NEVER be forwarded to the upstream container.
 *
 * These are hop-by-hop headers (RFC 7230 §6.1), Cloudflare-internal headers,
 * or headers the runtime/`fetch` will recompute. Forwarding them either
 * corrupts the proxied request or leaks edge infrastructure details.
 *
 * Matching is case-insensitive; keep entries lowercase.
 */
export const REQUEST_HEADER_DENYLIST: ReadonlySet<string> = new Set<string>([
  // Hop-by-hop (RFC 7230 §6.1)
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  // The runtime sets Host from the upstream URL; never override it.
  "host",
  // Let `fetch` negotiate compression with the upstream itself.
  "accept-encoding",
  // Length is recomputed from the actual (re)streamed body.
  "content-length",
  // Cloudflare-internal / edge-infrastructure headers — strip to avoid leaks.
  "cf-connecting-ip",
  "cf-ipcountry",
  "cf-ray",
  "cf-visitor",
  "cf-worker",
  "cf-ew-via",
  "cdn-loop",
  "x-real-ip",
  "x-forwarded-host",
  "x-forwarded-proto",
]);

/**
 * Response headers that must NEVER be forwarded back to the browser.
 *
 * Hop-by-hop headers plus anything that would let the client cache an
 * analytics beacon or pin a connection to the upstream. `Set-Cookie` is
 * deliberately NOT denylisted — it is intercepted and rewritten in
 * `cookie.ts`. `Content-Encoding`/`Content-Length` are dropped because the
 * runtime decodes the upstream body and recomputes them.
 *
 * Matching is case-insensitive; keep entries lowercase.
 */
export const RESPONSE_HEADER_DENYLIST: ReadonlySet<string> = new Set<string>([
  // Hop-by-hop (RFC 7230 §6.1)
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  // Body re-encoding is handled by the runtime; let it recompute these.
  "content-encoding",
  "content-length",
  // Never let analytics endpoints be cached by intermediaries or the browser.
  "alt-svc",
]);

/**
 * Default sGTM endpoint path prefixes. A request whose pathname starts with
 * any of these is proxied to the upstream container. Operators can extend this
 * via the `EXTRA_PROXY_PATHS` env var.
 *
 * Covers GA4/gtag (`/g/collect`, `/gtag/js`), Universal Analytics-style
 * (`/j/collect`, `/collect`, `/r/collect`), the container bootstrap
 * (`/gtm.js`), Google Ads/Floodlight, and sGTM health (`/healthz`).
 */
export const DEFAULT_PROXY_PATHS: readonly string[] = [
  "/g/collect",
  "/j/collect",
  "/r/collect",
  "/collect",
  "/gtag/js",
  "/gtag/destination",
  "/gtm.js",
  "/gtm/",
  "/td",
  "/ccm/collect",
  "/pagead/",
  "/dc/",
  "/_dc",
  "/healthz",
];

/**
 * Cookie attribute model after parsing a single `Set-Cookie` header.
 * Attribute names are normalized to lowercase keys; flag attributes
 * (`secure`, `httponly`) are represented as boolean `true`.
 */
export interface ParsedCookie {
  /** Cookie name (the part before the first `=`). */
  name: string;
  /** Raw cookie value (everything up to the first `;`). */
  value: string;
  /** Ordered attributes keyed by lowercase name. */
  attributes: Map<string, string | true>;
}

/** A minimal structured logger surface used across the Worker. */
export interface Logger {
  debug(message: string, context?: Record<string, unknown>): void;
  info(message: string, context?: Record<string, unknown>): void;
  warn(message: string, context?: Record<string, unknown>): void;
  error(message: string, context?: Record<string, unknown>): void;
}
