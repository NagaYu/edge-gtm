/**
 * EdgeGTM — Cloudflare Workers entrypoint.
 *
 * Flow:
 *   1. Validate the incoming request and parse runtime config from `Env`.
 *   2. Decide whether the request targets an sGTM endpoint (path allowlist).
 *   3. Build a sanitized upstream request: copy safe headers, strip hop-by-hop
 *      and Cloudflare-internal headers, inject `X-Forwarded-For` and the GTM
 *      preview header, and forward the body verbatim.
 *   4. `fetch` the upstream sGTM container.
 *   5. Rewrite every `Set-Cookie` into a hardened first-party cookie and stream
 *      the response back to the browser.
 *
 * Everything is built on Web Standards APIs (Request/Response/Headers/fetch)
 * with strict typing and defensive error handling so it survives production
 * traffic spikes without leaking 5xx noise from the upstream.
 */

import { rewriteSetCookies } from "./cookie";
import {
  DEFAULT_PROXY_PATHS,
  REQUEST_HEADER_DENYLIST,
  RESPONSE_HEADER_DENYLIST,
  type Env,
  type LogLevel,
  type Logger,
  type RuntimeConfig,
} from "./types";

/** Methods that are allowed to carry a request body to the upstream. */
const BODY_METHODS: ReadonlySet<string> = new Set(["POST", "PUT", "PATCH"]);

/** Methods this proxy accepts at all. */
const ALLOWED_METHODS: ReadonlySet<string> = new Set([
  "GET",
  "POST",
  "OPTIONS",
  "HEAD",
]);

/** Default cookie lifetime if `COOKIE_MAX_AGE_DAYS` is missing/invalid. */
const DEFAULT_COOKIE_MAX_AGE_DAYS = 400;

/** Severity rank used by the structured logger to filter output. */
const LOG_RANK: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

/**
 * Create a structured JSON logger bound to a request id and the active level.
 * Output goes to `console.*` which Cloudflare surfaces via `wrangler tail` and
 * the Workers Logs / Logpush pipelines.
 */
function createLogger(level: LogLevel, requestId: string): Logger {
  const threshold = LOG_RANK[level];

  const write = (
    lvl: LogLevel,
    message: string,
    context?: Record<string, unknown>,
  ): void => {
    if (LOG_RANK[lvl] < threshold) {
      return;
    }
    const entry = {
      level: lvl,
      msg: message,
      rid: requestId,
      ...context,
    };
    const line = JSON.stringify(entry);
    if (lvl === "error") {
      console.error(line);
    } else if (lvl === "warn") {
      console.warn(line);
    } else {
      console.log(line);
    }
  };

  return {
    debug: (m, c) => write("debug", m, c),
    info: (m, c) => write("info", m, c),
    warn: (m, c) => write("warn", m, c),
    error: (m, c) => write("error", m, c),
  };
}

/** Coerce an arbitrary env string into a valid {@link LogLevel}. */
function toLogLevel(raw: string | undefined): LogLevel {
  switch ((raw ?? "").toLowerCase()) {
    case "debug":
      return "debug";
    case "warn":
      return "warn";
    case "error":
      return "error";
    case "info":
    default:
      return "info";
  }
}

/** Normalize a cookie domain to a leading-dot form, or `null` to omit. */
function normalizeCookieDomain(raw: string | undefined): string | null {
  if (raw === undefined) {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  // A leading dot makes the cookie valid for the domain and all subdomains.
  return trimmed.startsWith(".") ? trimmed : `.${trimmed}`;
}

/**
 * Validate and transform the raw {@link Env} into a strongly-typed
 * {@link RuntimeConfig}. Throws a descriptive `Error` when the mandatory
 * `GTM_CONTAINER_URL` is missing or malformed.
 */
export function parseConfig(env: Env): RuntimeConfig {
  const rawUpstream = (env.GTM_CONTAINER_URL ?? "").trim();
  if (rawUpstream.length === 0) {
    throw new Error("GTM_CONTAINER_URL is not configured.");
  }

  let upstream: URL;
  try {
    upstream = new URL(rawUpstream);
  } catch {
    throw new Error(
      `GTM_CONTAINER_URL is not a valid absolute URL: "${rawUpstream}"`,
    );
  }
  if (upstream.protocol !== "https:" && upstream.protocol !== "http:") {
    throw new Error(
      `GTM_CONTAINER_URL must use http(s): "${rawUpstream}"`,
    );
  }

  const previewRaw = (env.GTM_PREVIEW_HEADER ?? "").trim();
  const previewHeader = previewRaw.length > 0 ? previewRaw : null;

  const cookieDomain = normalizeCookieDomain(env.COOKIE_DOMAIN);

  const maxAgeDays = Number.parseInt(
    (env.COOKIE_MAX_AGE_DAYS ?? "").trim(),
    10,
  );
  const cookieMaxAgeSeconds =
    (Number.isFinite(maxAgeDays) && maxAgeDays > 0
      ? maxAgeDays
      : DEFAULT_COOKIE_MAX_AGE_DAYS) * 86_400;

  const extraPaths = (env.EXTRA_PROXY_PATHS ?? "")
    .split(",")
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  const proxyPaths = [...DEFAULT_PROXY_PATHS, ...extraPaths];

  const forwardClientIp =
    (env.FORWARD_CLIENT_IP ?? "true").trim().toLowerCase() !== "false";

  const logLevel = toLogLevel(env.LOG_LEVEL);

  return {
    upstream,
    previewHeader,
    cookieDomain,
    cookieMaxAgeSeconds,
    proxyPaths,
    forwardClientIp,
    logLevel,
  };
}

/** Whether `pathname` matches any configured sGTM proxy path prefix. */
export function isProxyPath(
  pathname: string,
  proxyPaths: readonly string[],
): boolean {
  for (const prefix of proxyPaths) {
    if (pathname === prefix || pathname.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

/**
 * Build the sanitized upstream `Request` from the incoming client request and
 * the resolved configuration.
 */
function buildUpstreamRequest(
  incoming: Request,
  config: RuntimeConfig,
): Request {
  const incomingUrl = new URL(incoming.url);

  // Preserve path + query, swap the origin to the upstream container.
  const upstreamUrl = new URL(config.upstream.toString());
  // Join base path (if the upstream URL itself has one) with the request path.
  const basePath = upstreamUrl.pathname.replace(/\/+$/, "");
  upstreamUrl.pathname = `${basePath}${incomingUrl.pathname}`;
  upstreamUrl.search = incomingUrl.search;

  // Copy through only the headers that are safe to forward.
  const headers = new Headers();
  incoming.headers.forEach((value, key) => {
    if (REQUEST_HEADER_DENYLIST.has(key.toLowerCase())) {
      return;
    }
    headers.set(key, value);
  });

  // Preserve original client IP for sGTM geo/IP enrichment.
  if (config.forwardClientIp) {
    const clientIp =
      incoming.headers.get("cf-connecting-ip") ??
      incoming.headers.get("x-real-ip");
    if (clientIp !== null && clientIp.length > 0) {
      const existingXff = incoming.headers.get("x-forwarded-for");
      headers.set(
        "x-forwarded-for",
        existingXff !== null && existingXff.length > 0
          ? `${existingXff}, ${clientIp}`
          : clientIp,
      );
    }
    const country = incoming.headers.get("cf-ipcountry");
    if (country !== null && country.length > 0) {
      // sGTM reads this for country-based logic; forward under a stable name.
      headers.set("x-geo-country", country);
    }
  }

  // Keep Preview/Debug mode working through the proxy.
  if (config.previewHeader !== null) {
    headers.set("x-gtm-server-preview", config.previewHeader);
  }

  // Tell the upstream we are an honest proxy and where the request originated.
  headers.set("x-forwarded-host", incomingUrl.host);
  headers.set("x-forwarded-proto", incomingUrl.protocol.replace(":", ""));

  const method = incoming.method.toUpperCase();
  const init: RequestInit = {
    method,
    headers,
    redirect: "manual",
  };

  // Only attach a body for methods that carry one.
  if (BODY_METHODS.has(method)) {
    init.body = incoming.body;
  }

  return new Request(upstreamUrl.toString(), init);
}

/**
 * Build the final client-facing `Response` from the upstream response: copy
 * safe headers, install rewritten first-party cookies, and stream the body.
 */
function buildClientResponse(
  upstreamResponse: Response,
  config: RuntimeConfig,
  now: number,
): Response {
  const headers = new Headers();

  // Copy through safe headers (everything except hop-by-hop, re-encoded, and
  // `set-cookie`, which we handle separately).
  upstreamResponse.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (lower === "set-cookie") {
      return;
    }
    if (RESPONSE_HEADER_DENYLIST.has(lower)) {
      return;
    }
    headers.set(key, value);
  });

  // Analytics beacons must never be cached by the browser or intermediaries.
  if (!headers.has("cache-control")) {
    headers.set("cache-control", "no-store, no-cache, must-revalidate");
  }

  // Rewrite and install first-party cookies.
  const cookies = rewriteSetCookies(upstreamResponse.headers, config, now);
  for (const cookie of cookies) {
    headers.append("set-cookie", cookie);
  }

  // Mark the proxy for observability without leaking upstream internals.
  headers.set("x-edge-gtm", "1");

  // 204/304 and HEAD responses must not carry a body.
  const status = upstreamResponse.status;
  const hasBody = status !== 204 && status !== 304;

  return new Response(hasBody ? upstreamResponse.body : null, {
    status,
    statusText: upstreamResponse.statusText,
    headers,
  });
}

/** Build a small JSON error response without leaking internals to clients. */
function jsonError(status: number, message: string): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-edge-gtm": "1",
    },
  });
}

/**
 * Generate a short request id for log correlation. Uses `crypto.randomUUID`
 * which is available in the Workers runtime.
 */
function newRequestId(): string {
  try {
    return crypto.randomUUID().slice(0, 8);
  } catch {
    return "00000000";
  }
}

export default {
  /**
   * The Worker fetch handler. Cloudflare invokes this for every request routed
   * to the Worker.
   */
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const requestId = newRequestId();

    // Parse + validate configuration up front. A misconfiguration is an
    // operator error (500), surfaced clearly in logs but opaque to clients.
    let config: RuntimeConfig;
    try {
      config = parseConfig(env);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      // Use a default logger level since config (and thus level) is unknown.
      createLogger("error", requestId).error("Configuration error", {
        error: message,
      });
      return jsonError(500, "EdgeGTM is misconfigured.");
    }

    const log = createLogger(config.logLevel, requestId);
    const url = new URL(request.url);
    const method = request.method.toUpperCase();

    // Method gate.
    if (!ALLOWED_METHODS.has(method)) {
      log.warn("Method not allowed", { method, path: url.pathname });
      return new Response("Method Not Allowed", {
        status: 405,
        headers: {
          allow: "GET, HEAD, POST, OPTIONS",
          "cache-control": "no-store",
          "x-edge-gtm": "1",
        },
      });
    }

    // Lightweight liveness endpoint for uptime monitors (never proxied).
    if (url.pathname === "/__edgegtm/health") {
      return new Response(
        JSON.stringify({ status: "ok", upstream: config.upstream.host }),
        {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "no-store",
            "x-edge-gtm": "1",
          },
        },
      );
    }

    // Only proxy known sGTM endpoints; everything else is 404 so the Worker
    // can't be abused as an open proxy.
    if (!isProxyPath(url.pathname, config.proxyPaths)) {
      log.debug("Path not proxied", { path: url.pathname });
      return jsonError(404, "Not found.");
    }

    const startedAt = Date.now();
    let upstreamRequest: Request;
    try {
      upstreamRequest = buildUpstreamRequest(request, config);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      log.error("Failed to build upstream request", { error: message });
      return jsonError(502, "Bad gateway.");
    }

    // Forward to the upstream sGTM container with robust error handling.
    let upstreamResponse: Response;
    try {
      upstreamResponse = await fetch(upstreamRequest);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      log.error("Upstream fetch failed", {
        error: message,
        upstream: config.upstream.host,
        path: url.pathname,
      });
      // 502: we reached the edge but could not reach the origin container.
      return jsonError(502, "Upstream sGTM container is unreachable.");
    }

    let clientResponse: Response;
    try {
      clientResponse = buildClientResponse(
        upstreamResponse,
        config,
        Date.now(),
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      log.error("Failed to build client response", { error: message });
      // Ensure the upstream body is drained so we don't leak the connection.
      ctx.waitUntil(
        upstreamResponse.body?.cancel().catch(() => undefined) ??
          Promise.resolve(),
      );
      return jsonError(502, "Bad gateway.");
    }

    log.info("Proxied", {
      method,
      path: url.pathname,
      status: upstreamResponse.status,
      durationMs: Date.now() - startedAt,
    });

    return clientResponse;
  },
} satisfies ExportedHandler<Env>;
