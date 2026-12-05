/**
 * API Forge — OpenAPI URL Discovery Engine (Mode B)
 *
 * Discovers OpenAPI documentation from an unfamiliar API base URL:
 * - Probes a small, strictly bounded list of standard documentation endpoints
 * - Uses existing hardened HTTP transport with connection-level SSRF defense & DNS pinning
 * - Never crawls arbitrary links or executes user code
 * - Bounded timeouts (3s per probe) and response caps (5MB)
 * - Converts discovered spec into normalized API Inventory
 */

import { executeSecureRequest } from "../tester/transport";
import { parseOpenApiDocument } from "../contract/parser";
import { discoverOperations } from "../contract/discovery";
import type { UrlDiscoveryProbe, UrlDiscoveryResult, ApiInventory, ApiInventoryItem, AuthSchemeType } from "./types";

const COMMON_DOC_PATHS = [
  "/openapi.json",
  "/swagger.json",
  "/api-docs",
  "/v3/api-docs",
  "/docs/openapi.json",
  "/api/openapi.json",
  "/swagger/v1/swagger.json",
  "/openapi.yaml",
];

const PROBE_TIMEOUT_MS = 3000;
const MAX_SPEC_BYTES = 5 * 1024 * 1024; // 5MB

/**
 * Determine the primary auth scheme type from security scheme definitions
 */
function classifyAuthScheme(schemeObj: unknown): AuthSchemeType {
  if (!schemeObj || typeof schemeObj !== "object") return "none";
  const s = schemeObj as Record<string, unknown>;
  const type = String(s["type"] || "").toLowerCase();

  if (type === "http") {
    const scheme = String(s["scheme"] || "").toLowerCase();
    if (scheme === "bearer") return "bearer";
    if (scheme === "basic") return "basic";
    return "custom";
  }
  if (type === "apikey") return "apiKey";
  if (type === "oauth2") return "oauth2";
  if (type === "openidconnect") return "openIdConnect";
  return "custom";
}

/**
 * Converts discovered operations into an ApiInventory
 */
export function buildInventoryFromSummary(
  summary: ReturnType<typeof discoverOperations>,
  mode: "openapi-import" | "openapi-url" = "openapi-url"
): ApiInventory {
  const securitySchemes = summary.securitySchemes || {};

  const items: ApiInventoryItem[] = summary.operations.map((op) => {
    let authType: AuthSchemeType = "none";
    const authSchemeNames: string[] = [];

    const effectiveSecurity = op.security && op.security.length > 0
      ? op.security
      : summary.globalSecurity;

    if (effectiveSecurity && effectiveSecurity.length > 0) {
      for (const req of effectiveSecurity) {
        for (const schemeName of Object.keys(req)) {
          authSchemeNames.push(schemeName);
          const schemeDef = (securitySchemes as Record<string, unknown>)[schemeName];
          const detectedType = classifyAuthScheme(schemeDef);
          if (authType === "none" || (authType === "custom" && detectedType !== "custom")) {
            authType = detectedType;
          }
        }
      }
    }

    return {
      ...op,
      authType,
      authSchemeNames: authSchemeNames.length > 0 ? authSchemeNames : undefined,
      isManual: false,
    };
  });

  return {
    title: summary.title,
    version: summary.version,
    description: summary.description,
    mode,
    discoveredAt: new Date().toISOString(),
    servers: summary.servers,
    securitySchemes: summary.securitySchemes,
    globalSecurity: summary.globalSecurity,
    totalPaths: summary.totalPaths,
    totalOperations: summary.totalOperations,
    operations: items,
  };
}

/**
 * Probes a base URL to discover OpenAPI specifications automatically.
 */
export async function discoverOpenApiFromUrl(rawBaseUrl: string): Promise<UrlDiscoveryResult> {
  const cleanBase = rawBaseUrl.trim().replace(/\/+$/, "");

  // Basic sanity check on URL scheme
  if (!cleanBase.startsWith("http://") && !cleanBase.startsWith("https://")) {
    return {
      success: false,
      baseUrl: rawBaseUrl,
      probes: [],
      error: "Base URL must start with http:// or https://",
    };
  }

  const probes: UrlDiscoveryProbe[] = [];

  for (const docPath of COMMON_DOC_PATHS) {
    const probeUrl = `${cleanBase}${docPath}`;
    const start = performance.now();

    try {
      const response = await executeSecureRequest({
        method: "GET",
        url: probeUrl,
        headers: {
          Accept: "application/json, application/yaml, application/x-yaml, text/yaml, text/plain, */*",
        },
        timeoutMs: PROBE_TIMEOUT_MS,
        maxResponseSizeBytes: MAX_SPEC_BYTES,
      });

      const durationMs = Math.round(performance.now() - start);

      if (response.statusCode === 200 && response.rawBody.trim().length > 0) {
        // Attempt parsing as OpenAPI
        try {
          const doc = parseOpenApiDocument(response.rawBody);
          const summary = discoverOperations(doc);
          const inventory = buildInventoryFromSummary(summary, "openapi-url");

          probes.push({
            path: docPath,
            status: 200,
            durationMs,
            found: true,
          });

          return {
            success: true,
            baseUrl: cleanBase,
            discoveredUrl: probeUrl,
            probes,
            rawSpec: response.rawBody,
            specSummary: summary,
            inventory,
          };
        } catch {
          // Response returned 200 but wasn't a valid OpenAPI 3.x document
          probes.push({
            path: docPath,
            status: 200,
            error: "Received HTTP 200, but content is not a valid OpenAPI 3.0/3.1 document.",
            durationMs,
            found: false,
          });
        }
      } else {
        probes.push({
          path: docPath,
          status: response.statusCode,
          durationMs,
          found: false,
        });
      }
    } catch (probeErr) {
      const durationMs = Math.round(performance.now() - start);
      probes.push({
        path: docPath,
        status: null,
        error: probeErr instanceof Error ? probeErr.message : "Request failed",
        durationMs,
        found: false,
      });
    }
  }

  return {
    success: false,
    baseUrl: cleanBase,
    probes,
    error: `No OpenAPI specification found at standard documentation paths for ${cleanBase}. You can upload a specification file or configure endpoints manually.`,
  };
}
