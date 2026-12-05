/**
 * API Forge — Security Misconfiguration Scanner Engine (Phase 3E-B)
 *
 * Implements automated, evidence-based security misconfiguration scanning:
 * - CORS Security Probes (Reflected origins, null origin, credentials, preflight OPTIONS)
 * - HTTP Security Headers Audit (HSTS, CSP, X-Content-Type-Options, X-Frame-Options)
 * - Cookie Security Audit (Secure, HttpOnly, SameSite, Session vs Preference)
 * - Cache Control Audit (Authenticated vs Public caching, Vary headers)
 * - Configuration & Debug Disclosure (Server banners, X-Powered-By, stack traces)
 * - Transport Security Audit (Plain HTTP credentials, HTTPS enforcement)
 *
 * Execution Safeguards:
 * - Hardened HTTP transport with loopback validation and SSRF interception
 * - Bounded request counts (requestBudgetLimit)
 * - Read-only preference; non-destructive evaluation
 * - Full credential and session token redaction
 */

import { executeSecureRequest } from "../tester/transport";
import type { TransportOptions, TransportResponse } from "../tester/transport";
import type {
  MisconfigCheckDomain,
  MisconfigScanRequest,
  MisconfigScanResponse,
  MisconfigScanSummary,
  MisconfigSecurityFinding,
  MisconfigTargetEndpoint,
  PlannedMisconfigCheck,
  TargetOperationRef,
  DeploymentEnvironmentPolicy,
} from "./misconfig-types";
import {
  generatePlannedMisconfigChecks,
  parseSetCookieHeader,
  analyzeCookieSecurity,
  analyzeCorsResponse,
  analyzeSecurityHeaders,
  analyzeCacheSecurity,
  analyzeConfigurationDisclosure,
  analyzeTransportSecurity,
} from "./misconfig-signatures";

export { generatePlannedMisconfigChecks } from "./misconfig-signatures";

export async function runMisconfigurationScan(
  request: MisconfigScanRequest
): Promise<MisconfigScanResponse> {
  const startTime = new Date().toISOString();
  const startMs = Date.now();

  const {
    baseUrl,
    targets,
    enabledDomains,
    environmentPolicy = {},
    authHeader,
    requestBudgetLimit = 40,
    timeoutMs = 4000,
  } = request;

  const isProduction = Boolean(environmentPolicy.isProduction);
  const isHttps = baseUrl.toLowerCase().startsWith("https:");

  const plannedChecks: PlannedMisconfigCheck[] = generatePlannedMisconfigChecks(
    targets,
    enabledDomains,
    environmentPolicy
  );

  const findings: MisconfigSecurityFinding[] = [];
  let executedRequests = 0;
  let executionErrors = 0;

  const domainsToRun = new Set<MisconfigCheckDomain>(
    enabledDomains || [
      "CORS_CONFIGURATION",
      "SECURITY_HEADERS",
      "COOKIE_SECURITY",
      "CACHE_CONTROL",
      "TRANSPORT_SECURITY",
      "CONFIGURATION_DISCLOSURE",
    ]
  );

  for (const target of targets) {
    if (executedRequests >= requestBudgetLimit) {
      break; // Enforce strict request budget
    }

    const opRef: TargetOperationRef = {
      operationId: target.operationId,
      method: target.method,
      path: target.path,
    };

    const targetUrl = new URL(
      target.path.startsWith("/") ? target.path : `/${target.path}`,
      baseUrl
    ).toString();

    // 0. Transport Security Analysis (Evaluates protocol & cleartext auth transmission)
    if (domainsToRun.has("TRANSPORT_SECURITY")) {
      const transFindings = analyzeTransportSecurity({
        target: opRef,
        targetUrl,
        hasAuthHeader: Boolean(authHeader || target.authRequired),
        isProduction,
      });
      findings.push(...transFindings);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // PROBE 1: BASELINE EXECUTION
    // Observes default response headers, cookies, cache directives, server banners
    // ─────────────────────────────────────────────────────────────────────────
    let baselineRes: TransportResponse | null = null;
    executedRequests++;

    const baseHeaders: Record<string, string> = {
      Accept: "application/json, text/plain, */*",
      ...(target.sampleHeaders || {}),
    };
    if (authHeader) {
      baseHeaders["Authorization"] = authHeader;
    }

    try {
      baselineRes = await executeSecureRequest({
        url: targetUrl,
        method: target.method,
        headers: baseHeaders,
        timeoutMs,
        maxResponseSizeBytes: 256 * 1024,
      });
    } catch (err) {
      executionErrors++;
      findings.push({
        id: `err-baseline-${target.operationId}`,
        checkId: `check-baseline-${target.operationId}`,
        securityDomain: "CONFIGURATION_DISCLOSURE",
        outcome: "EXECUTION_ERROR",
        severity: "INFO",
        confidence: "LOW",
        title: `Failed to execute baseline probe on ${target.method} ${target.path}`,
        description: err instanceof Error ? err.message : String(err),
        affectedOperation: opRef,
        evidence: { requestUrl: targetUrl },
        remediation: "Ensure the target server is reachable and endpoints are accessible.",
        owaspCategory: "API8:2023 Security Misconfiguration",
      });
      continue;
    }

    const baselineHeaders = baselineRes.headers;
    const contentType = baselineHeaders["content-type"] || "";
    const bodyStr = baselineRes.rawBody;

    // 1. Security Headers Analysis
    if (domainsToRun.has("SECURITY_HEADERS")) {
      const headerFindings = analyzeSecurityHeaders({
        target: opRef,
        statusCode: baselineRes.statusCode,
        responseHeaders: baselineHeaders,
        contentType,
        isHttps,
        isProduction,
      });
      findings.push(...headerFindings);
    }

    // 2. Cookie Security Analysis
    if (domainsToRun.has("COOKIE_SECURITY")) {
      const setCookieHeader = baselineHeaders["set-cookie"];
      if (setCookieHeader) {
        // Can be comma or newline separated for multiple cookies
        const rawCookies = setCookieHeader.split(/\r?\n/).filter(Boolean);
        for (const raw of rawCookies) {
          const parsed = parseSetCookieHeader(raw);
          const cookieFindings = analyzeCookieSecurity(
            parsed,
            opRef,
            isHttps,
            isProduction
          );
          findings.push(...cookieFindings);
        }
      }
    }

    // 3. Cache Security Analysis
    if (domainsToRun.has("CACHE_CONTROL")) {
      const cacheFindings = analyzeCacheSecurity({
        target: opRef,
        responseHeaders: baselineHeaders,
        authRequired: target.authRequired || Boolean(authHeader),
      });
      findings.push(...cacheFindings);
    }

    // 4. Configuration & Debug Disclosure Analysis
    if (domainsToRun.has("CONFIGURATION_DISCLOSURE")) {
      const discFindings = analyzeConfigurationDisclosure({
        target: opRef,
        statusCode: baselineRes.statusCode,
        responseHeaders: baselineHeaders,
        responseBodyStr: bodyStr,
      });
      findings.push(...discFindings);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // PROBES 2-4: CORS SECURITY EVALUATION
    // ─────────────────────────────────────────────────────────────────────────
    if (domainsToRun.has("CORS_CONFIGURATION") && executedRequests < requestBudgetLimit) {
      // 2A. Untrusted Synthetic Origin Probe
      const untrustedOrigin = "https://untrusted-attacker.example.com";
      executedRequests++;
      try {
        const corsRes = await executeSecureRequest({
          url: targetUrl,
          method: target.method,
          headers: {
            ...baseHeaders,
            Origin: untrustedOrigin,
          },
          timeoutMs,
          maxResponseSizeBytes: 64 * 1024,
        });

        const corsFindings = analyzeCorsResponse({
          target: opRef,
          probeOrigin: untrustedOrigin,
          responseHeaders: corsRes.headers,
          authRequired: target.authRequired || Boolean(authHeader),
          isPublicApi: environmentPolicy.isPublicApi,
          expectedAllowedOrigins: environmentPolicy.expectedAllowedOrigins,
        });
        findings.push(...corsFindings);
      } catch {
        // Ignore individual probe connection errors
      }

      // 2B. Null Origin Probe (if budget permits)
      if (executedRequests < requestBudgetLimit) {
        executedRequests++;
        try {
          const nullOriginRes = await executeSecureRequest({
            url: targetUrl,
            method: target.method,
            headers: {
              ...baseHeaders,
              Origin: "null",
            },
            timeoutMs,
            maxResponseSizeBytes: 64 * 1024,
          });

          const nullFindings = analyzeCorsResponse({
            target: opRef,
            probeOrigin: "null",
            responseHeaders: nullOriginRes.headers,
            authRequired: target.authRequired || Boolean(authHeader),
            isPublicApi: environmentPolicy.isPublicApi,
            expectedAllowedOrigins: environmentPolicy.expectedAllowedOrigins,
          });
          findings.push(...nullFindings);
        } catch {
          // Ignore
        }
      }

      // 2C. Preflight OPTIONS Probe (if budget permits)
      if (executedRequests < requestBudgetLimit) {
        executedRequests++;
        try {
          const preflightRes = await executeSecureRequest({
            url: targetUrl,
            method: "OPTIONS",
            headers: {
              Origin: untrustedOrigin,
              "Access-Control-Request-Method": target.method,
              "Access-Control-Request-Headers": "Authorization, Content-Type",
            },
            timeoutMs,
            maxResponseSizeBytes: 64 * 1024,
          });

          // Check preflight consistency
          const preflightAcao = preflightRes.headers["access-control-allow-origin"];
          const preflightAcac = preflightRes.headers["access-control-allow-credentials"]?.toLowerCase();
          if (preflightAcao?.toLowerCase() === untrustedOrigin && preflightAcac === "true") {
            findings.push({
              id: `cors-preflight-leak-${target.operationId}`,
              checkId: `check-cors-preflight-${target.operationId}`,
              securityDomain: "CORS_CONFIGURATION",
              outcome: "CONFIRMED_VULNERABILITY",
              severity: "CRITICAL",
              confidence: "CONFIRMED",
              title: "Preflight Response Approves Arbitrary Origin with Credentials",
              description: `OPTIONS preflight response confirmed cross-origin access for '${untrustedOrigin}' with 'Access-Control-Allow-Credentials: true'.`,
              affectedOperation: opRef,
              affectedHeaderOrDirective: "OPTIONS Preflight",
              evidence: {
                requestMethod: "OPTIONS",
                requestHeaders: {
                  Origin: untrustedOrigin,
                  "Access-Control-Request-Method": target.method,
                },
                responseHeaders: {
                  "access-control-allow-origin": preflightAcao,
                  "access-control-allow-credentials": preflightAcac,
                },
              },
              remediation: "Ensure preflight OPTIONS handlers validate the Origin header against an approved whitelist.",
              owaspCategory: "API8:2023 Security Misconfiguration",
              cweId: "CWE-942",
            });
          }
        } catch {
          // Preflight might return 404 or 405, which is safe
        }
      }
    }
  }

  // Deduplicate findings by finding ID
  const seenIds = new Set<string>();
  const uniqueFindings: MisconfigSecurityFinding[] = [];
  for (const f of findings) {
    if (!seenIds.has(f.id)) {
      seenIds.add(f.id);
      uniqueFindings.push(f.id.length > 0 ? f : f);
    }
  }

  const durationMs = Date.now() - startMs;
  const endTime = new Date().toISOString();

  const summary: MisconfigScanSummary = {
    totalChecks: plannedChecks.length,
    findingsCount: uniqueFindings.length,
    confirmedVulnerabilities: uniqueFindings.filter((f) => f.outcome === "CONFIRMED_VULNERABILITY").length,
    suspiciousIndicators: uniqueFindings.filter((f) => f.outcome === "SUSPICIOUS_INDICATOR").length,
    recommendations: uniqueFindings.filter((f) => f.outcome === "SECURITY_RECOMMENDATION").length,
    noVulnerabilityObserved: uniqueFindings.filter((f) => f.outcome === "NO_VULNERABILITY_OBSERVED").length,
    notApplicable: uniqueFindings.filter((f) => f.outcome === "NOT_APPLICABLE").length,
    needsPolicyOrConfig: uniqueFindings.filter((f) => f.outcome === "NEEDS_POLICY" || f.outcome === "NEEDS_CONFIGURATION").length,
    inconclusive: uniqueFindings.filter((f) => f.outcome === "INCONCLUSIVE").length,
    executionErrors,
    durationMs,
    startTime,
    endTime,
  };

  return {
    summary,
    findings: uniqueFindings,
    plannedChecks,
  };
}
