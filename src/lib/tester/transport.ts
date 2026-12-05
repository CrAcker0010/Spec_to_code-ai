/**
 * API Forge — Secure HTTP Transport Layer
 *
 * Provides a hardened HTTP client with:
 * - Pre-connection SSRF validation
 * - Connection-level socket validation
 * - Manual, validated redirect handling (max 3 hops, re-validated per hop)
 * - Strict request and response size caps (1MB request, 2MB response)
 * - Precise nanosecond duration measurement
 * - Immediate socket teardown on violation or timeout
 */

import http from "node:http";
import https from "node:https";
import net from "node:net";
import {
  validateTargetUrl,
  sanitizeRequestHeaders,
  redactSensitiveHeaders,
  isRestrictedIp,
  isLocalTestingAllowed,
} from "./security";
import type { SanitizedResponsePreview } from "./types";

export interface TransportResponse {
  statusCode: number;
  statusMessage: string;
  headers: Record<string, string>;
  rawBody: string;
  jsonBody: unknown | null;
  durationMs: number;
  preview: SanitizedResponsePreview;
  redirectsFollowed: number;
  finalUrl: string;
}

export interface TransportOptions {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: string | object;
  timeoutMs?: number;
  maxRedirects?: number;
  maxResponseSizeBytes?: number;
}

const DEFAULT_TIMEOUT_MS = 5000;
const MAX_TIMEOUT_MS = 15000;
const MAX_REQUEST_SIZE_BYTES = 1 * 1024 * 1024; // 1MB
const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2MB
const DEFAULT_MAX_REDIRECTS = 3;

/**
 * Executes an HTTP/HTTPS request with strict SSRF enforcement and resource boundaries.
 */
export async function executeSecureRequest(options: TransportOptions): Promise<TransportResponse> {
  const {
    method,
    url: initialUrl,
    headers = {},
    body,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxRedirects = DEFAULT_MAX_REDIRECTS,
    maxResponseSizeBytes = DEFAULT_MAX_RESPONSE_BYTES,
  } = options;

  const boundedTimeout = Math.min(Math.max(timeoutMs, 100), MAX_TIMEOUT_MS);

  // Format request body
  let requestData: Buffer | null = null;
  const safeHeaders = sanitizeRequestHeaders(headers);

  if (body !== undefined && body !== null) {
    if (typeof body === "string") {
      requestData = Buffer.from(body, "utf8");
    } else {
      requestData = Buffer.from(JSON.stringify(body), "utf8");
      if (!safeHeaders["content-type"] && !safeHeaders["Content-Type"]) {
        safeHeaders["Content-Type"] = "application/json";
      }
    }

    if (requestData.length > MAX_REQUEST_SIZE_BYTES) {
      throw new Error(`Request payload exceeds maximum allowed size of ${MAX_REQUEST_SIZE_BYTES} bytes.`);
    }

    safeHeaders["Content-Length"] = String(requestData.length);
  }

  let currentUrl = initialUrl;
  let redirectsCount = 0;

  const totalStartTime = performance.now();

  while (true) {
    // 1. SSRF validation of the target URL before making connection
    const validation = await validateTargetUrl(currentUrl);
    if (!validation.valid || !validation.url) {
      throw new Error(`SSRF Block: ${validation.error || "Disallowed destination"}`);
    }

    const parsedUrl = validation.url;
    const isHttps = parsedUrl.protocol === "https:";
    const transport = isHttps ? https : http;

    // Execute single-hop request
    const hopResult = await new Promise<{
      statusCode: number;
      statusMessage: string;
      headers: Record<string, string>;
      body: string;
      isTruncated: boolean;
      redirectLocation?: string;
    }>((resolve, reject) => {
      let settled = false;

      const requestOptions: http.RequestOptions = {
        protocol: parsedUrl.protocol,
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || (isHttps ? 443 : 80),
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method: method.toUpperCase(),
        headers: safeHeaders,
        timeout: boundedTimeout,
      };

      // Pin connection to the pre-validated IP to eliminate DNS Rebinding (TOCTOU)
      if (validation.resolvedIp) {
        const pinnedIp = validation.resolvedIp;
        const ipFamily = net.isIP(pinnedIp) || 4;
        requestOptions.lookup = (_hostname, lookupOptions, cb: any) => {
          if (lookupOptions && typeof lookupOptions === "object" && lookupOptions.all) {
            cb(null, [{ address: pinnedIp, family: ipFamily }]);
          } else {
            cb(null, pinnedIp, ipFamily);
          }
        };
      }

      const req = transport.request(requestOptions, (res) => {
        const resHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v !== undefined) {
            resHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
          }
        }

        const statusCode = res.statusCode || 0;
        const statusMessage = res.statusMessage || "";

        // Check for redirect (301, 302, 303, 307, 308)
        if (
          [301, 302, 303, 307, 308].includes(statusCode) &&
          resHeaders["location"]
        ) {
          res.resume(); // discard body
          settled = true;
          return resolve({
            statusCode,
            statusMessage,
            headers: resHeaders,
            body: "",
            isTruncated: false,
            redirectLocation: resHeaders["location"],
          });
        }

        // Collect body chunks with size cap
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let isTruncated = false;

        res.on("data", (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes > maxResponseSizeBytes) {
            isTruncated = true;
            req.destroy(new Error(`Response exceeded maximum size of ${maxResponseSizeBytes} bytes.`));
          } else {
            chunks.push(chunk);
          }
        });

        res.on("end", () => {
          if (settled) return;
          settled = true;
          const bodyBuffer = Buffer.concat(chunks);
          resolve({
            statusCode,
            statusMessage,
            headers: resHeaders,
            body: bodyBuffer.toString("utf8"),
            isTruncated,
          });
        });

        res.on("error", (err) => {
          if (settled) return;
          settled = true;
          reject(err);
        });
      });

      req.on("socket", (socket) => {
        const checkRemote = () => {
          const remote = socket.remoteAddress;
          if (remote && isRestrictedIp(remote)) {
            const allowLocal = isLocalTestingAllowed();
            if (!allowLocal || (!remote.startsWith("127.") && remote !== "::1")) {
              req.destroy(
                new Error(`SSRF Block: Connected socket remote address ${remote} belongs to a restricted network.`)
              );
            }
          }
        };

        if (socket.connecting) {
          socket.once("connect", checkRemote);
        } else {
          checkRemote();
        }
      });

      req.on("timeout", () => {
        req.destroy(new Error(`Request timed out after ${boundedTimeout}ms.`));
      });

      req.on("error", (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      });

      if (requestData) {
        req.write(requestData);
      }
      req.end();
    });

    // Check if we need to follow a redirect
    if (hopResult.redirectLocation) {
      if (redirectsCount >= maxRedirects) {
        throw new Error(`Exceeded maximum redirect limit of ${maxRedirects}.`);
      }

      // Resolve redirect location against current URL
      let nextUrl: string;
      try {
        nextUrl = new URL(hopResult.redirectLocation, currentUrl).toString();
      } catch {
        throw new Error(`Invalid redirect Location header: "${hopResult.redirectLocation}".`);
      }

      // Re-validate next URL on next loop iteration
      currentUrl = nextUrl;
      redirectsCount++;

      // If domain changes, strip Authorization for security
      try {
        const nextParsed = new URL(nextUrl);
        if (nextParsed.hostname !== parsedUrl.hostname) {
          delete safeHeaders["authorization"];
          delete safeHeaders["Authorization"];
        }
      } catch {
        // Handled on next iteration
      }

      continue;
    }

    // Success response reached
    const totalEndTime = performance.now();
    const durationMs = Math.round(totalEndTime - totalStartTime);

    // Try parsing JSON
    let jsonBody: unknown = null;
    let isJson = false;
    const contentType = hopResult.headers["content-type"] || "";
    if (contentType.includes("application/json") || hopResult.body.trim().startsWith("{") || hopResult.body.trim().startsWith("[")) {
      try {
        jsonBody = JSON.parse(hopResult.body);
        isJson = true;
      } catch {
        isJson = false;
      }
    }

    // Prepare sanitized preview (first 4000 characters)
    let bodySnippet = hopResult.body;
    if (bodySnippet.length > 4000) {
      bodySnippet = bodySnippet.substring(0, 4000) + "\n... [Response body preview truncated at 4000 characters]";
    }
    if (hopResult.isTruncated) {
      bodySnippet += `\n... [Response exceeded size limit of ${maxResponseSizeBytes} bytes]`;
    }

    const preview: SanitizedResponsePreview = {
      headers: redactSensitiveHeaders(hopResult.headers),
      bodySnippet,
      sizeBytes: Buffer.byteLength(hopResult.body, "utf8"),
      contentType,
      isJson,
    };

    return {
      statusCode: hopResult.statusCode,
      statusMessage: hopResult.statusMessage,
      headers: hopResult.headers,
      rawBody: hopResult.body,
      jsonBody,
      durationMs,
      preview,
      redirectsFollowed: redirectsCount,
      finalUrl: currentUrl,
    };
  }
}
