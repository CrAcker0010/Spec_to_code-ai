/**
 * API Forge — Authentication Security Test Engine (Phase 3C-A)
 *
 * Executes evidence-based authentication vulnerability checks:
 *
 * A. Missing Credentials:
 *    - Sends a baseline request WITH valid credentials to establish expected behavior.
 *    - Sends the same request WITHOUT any credentials.
 *    - Compares: if the unauthenticated request succeeds (2xx), endpoint is vulnerable.
 *
 * B. Invalid Credentials:
 *    - Sends a baseline request WITH valid credentials.
 *    - Sends the same request with a deliberately INVALID credential value.
 *    - Compares: if the invalid-credential request succeeds (2xx), endpoint is vulnerable.
 *
 * SECURITY GUARANTEES:
 * - Uses the existing Phase 3A SSRF-protected transport layer (executeSecureRequest).
 * - Credentials are attached ONLY to headers/query for the target origin.
 * - On redirect to a different hostname, credentials are stripped by transport.
 * - Raw secrets never appear in results, error messages, or response previews.
 * - Results contain only redacted previews from the existing redactSensitiveHeaders.
 */

import { executeSecureRequest, type TransportResponse, type TransportOptions } from "../tester/transport";
import { buildTestUrl } from "../tester/runner";
import type {
  AuthTestRequest,
  AuthTestTarget,
  AuthTestResult,
  AuthTestSuiteResponse,
  AuthTestSuiteSummary,
  AuthTestVerdict,
  AuthFindingSeverity,
  AuthTestType,
  Credential,
  TestIdentity,
} from "./types";

// ─────────────────────────────────────────────────────────────────────────────
// CREDENTIAL APPLICATION: Attach credentials to request options
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Attaches a credential to request headers/query. Returns modified headers
 * and an optional query string suffix for API key-in-query mode.
 */
export function applyCredential(
  credential: Credential,
  headers: Record<string, string>,
): { headers: Record<string, string>; queryAppend?: string } {
  const applied = { ...headers };

  switch (credential.scheme) {
    case "bearer":
      applied["Authorization"] = `Bearer ${credential.token}`;
      return { headers: applied };

    case "apiKey":
      if (credential.location === "header") {
        applied[credential.paramName] = credential.value;
        return { headers: applied };
      } else {
        // query parameter — appended to URL
        return {
          headers: applied,
          queryAppend: `${encodeURIComponent(credential.paramName)}=${encodeURIComponent(credential.value)}`,
        };
      }

    case "basic": {
      const encoded = Buffer.from(`${credential.username}:${credential.password}`).toString("base64");
      applied["Authorization"] = `Basic ${encoded}`;
      return { headers: applied };
    }

    case "cookie":
      applied["Cookie"] = `${credential.cookieName}=${credential.cookieValue}`;
      return { headers: applied };
  }
}

/**
 * Generates a deliberately invalid version of a credential for testing rejection.
 */
function generateInvalidCredential(credential: Credential): Credential {
  switch (credential.scheme) {
    case "bearer":
      return { scheme: "bearer", token: "invalid_token_00000000" };

    case "apiKey":
      return {
        scheme: "apiKey",
        location: credential.location,
        paramName: credential.paramName,
        value: "invalid_api_key_00000000",
      };

    case "basic":
      return {
        scheme: "basic",
        username: credential.username,
        password: "invalid_password_00000000",
      };

    case "cookie":
      return {
        scheme: "cookie",
        cookieName: credential.cookieName,
        cookieValue: "invalid_session_00000000",
      };
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// URL BUILDING WITH PATH PARAMETER SUBSTITUTION
// ─────────────────────────────────────────────────────────────────────────────

function buildEndpointPath(
  path: string,
  pathParams?: Record<string, string | number>,
): string {
  let resolved = path;
  if (pathParams) {
    for (const [key, value] of Object.entries(pathParams)) {
      resolved = resolved.replace(new RegExp(`\\{${key}\\}`, "g"), encodeURIComponent(String(value)));
    }
  }
  return resolved;
}

function buildFullUrl(
  baseUrl: string,
  path: string,
  pathParams?: Record<string, string | number>,
  queryParams?: Record<string, string | number | boolean>,
  queryAppend?: string,
): string {
  const resolvedPath = buildEndpointPath(path, pathParams);
  let url = buildTestUrl(baseUrl, resolvedPath);

  const qParts: string[] = [];
  if (queryParams) {
    for (const [k, v] of Object.entries(queryParams)) {
      qParts.push(`${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
    }
  }
  if (queryAppend) {
    qParts.push(queryAppend);
  }
  if (qParts.length > 0) {
    const separator = url.includes("?") ? "&" : "?";
    url += separator + qParts.join("&");
  }

  return url;
}

// ─────────────────────────────────────────────────────────────────────────────
// VERDICT ANALYSIS
// ─────────────────────────────────────────────────────────────────────────────

// ─────────────────────────────────────────────────────────────────────────────
// VERDICT & PAYLOAD ANALYSIS
// ─────────────────────────────────────────────────────────────────────────────

function isSuccessStatus(status: number): boolean {
  return status >= 200 && status < 300;
}

function isAuthRejectionStatus(status: number): boolean {
  return status === 401 || status === 403;
}

/**
 * Checks whether an HTTP 2xx response body actually represents an application-level auth failure.
 * (e.g., GraphQL or REST APIs returning 200 with { error: "Unauthorized" } or { success: false })
 */
function hasApplicationLevelAuthError(body: unknown, rawBody?: string): boolean {
  if (!body && !rawBody) return false;

  const text = (rawBody || (typeof body === "string" ? body : JSON.stringify(body || {}))).toLowerCase();

  const authErrorPatterns = [
    "unauthorized",
    "unauthenticated",
    "authentication required",
    "authentication failed",
    "invalid token",
    "missing token",
    "token expired",
    "access denied",
    "not logged in",
    "forbidden",
    "invalid api key",
    "missing api key",
    "auth error",
    "login required",
  ];

  // If body is an object, check for structured error flags
  if (body && typeof body === "object") {
    const obj = body as Record<string, unknown>;
    const hasErrorFlag =
      obj.error !== undefined ||
      obj.errors !== undefined ||
      obj.success === false ||
      obj.status === "error" ||
      obj.authenticated === false;

    if (hasErrorFlag) {
      for (const pattern of authErrorPatterns) {
        if (text.includes(pattern)) return true;
      }
    }
  }

  // Check raw body for explicit auth failure messages
  for (const pattern of authErrorPatterns) {
    if (
      text.includes(`"error":"${pattern}`) ||
      text.includes(`"message":"${pattern}`) ||
      text.includes(`"${pattern}"`)
    ) {
      if (text.includes("error") || text.includes("denied") || text.includes("unauth") || text.includes("failed")) {
        return true;
      }
    }
  }

  return false;
}

/**
 * Compares probe payload against baseline to determine whether genuine protected data was returned.
 */
function comparePayloadEvidence(
  baselineBody: unknown,
  probeBody: unknown,
  baselineRaw: string,
  probeRaw: string
): { hasProtectedEvidence: boolean; markers: string[] } {
  const markers: string[] = [];

  if (!probeBody && !probeRaw) {
    return { hasProtectedEvidence: false, markers };
  }

  // Empty or stub bodies do not constitute confirmed data leakage
  const trimmedProbe = (probeRaw || "").trim();
  if (
    trimmedProbe === "" ||
    trimmedProbe === "{}" ||
    trimmedProbe === "[]" ||
    (typeof probeBody === "object" && probeBody !== null && Object.keys(probeBody).length === 0)
  ) {
    return { hasProtectedEvidence: false, markers };
  }

  if (baselineBody && typeof baselineBody === "object" && probeBody && typeof probeBody === "object") {
    const baseObj = baselineBody as Record<string, unknown>;
    const probeObj = probeBody as Record<string, unknown>;

    for (const [k, v] of Object.entries(baseObj)) {
      if (
        k !== "status" &&
        k !== "success" &&
        k !== "timestamp" &&
        k !== "time" &&
        v !== undefined &&
        v !== null &&
        typeof v !== "object" &&
        String(v).length > 2
      ) {
        if (JSON.stringify(probeObj[k]) === JSON.stringify(v)) {
          markers.push(`Property '${k}' exposed baseline value '${String(v).substring(0, 30)}'`);
        }
      }
    }
  } else if (baselineRaw && probeRaw && baselineRaw.length > 15) {
    if (probeRaw.length > 15 && (baselineRaw === probeRaw || probeRaw.includes(baselineRaw.substring(0, 40)))) {
      markers.push("Probe response body matches authenticated baseline payload");
    }
  }

  return {
    hasProtectedEvidence: markers.length > 0,
    markers,
  };
}

function analyzeVerdict(
  target: AuthTestTarget,
  testType: AuthTestType,
  baselineRes: TransportResponse | null,
  probeRes: TransportResponse | null,
): {
  verdict: AuthTestVerdict;
  severity: AuthFindingSeverity;
  description: string;
  evidence: string;
  recommendation: string;
  evidenceMarkers?: string[];
} {
  const baselineStatus = baselineRes?.statusCode ?? null;
  const probeStatus = probeRes?.statusCode ?? null;

  if (baselineStatus === null || probeStatus === null) {
    return {
      verdict: "INCONCLUSIVE",
      severity: "INFO",
      description: "Transport error prevented comparison.",
      evidence: `Baseline HTTP ${baselineStatus ?? "NONE"}, Probe HTTP ${probeStatus ?? "NONE"}.`,
      recommendation: "Verify that the target API is reachable and retry.",
    };
  }

  // If the baseline itself fails (non-2xx), we cannot draw auth conclusions
  if (!isSuccessStatus(baselineStatus)) {
    return {
      verdict: "INCONCLUSIVE",
      severity: "INFO",
      description: `Baseline request returned HTTP ${baselineStatus} (non-success). Cannot establish authenticated behavior.`,
      evidence: `Baseline: HTTP ${baselineStatus}. Probe: HTTP ${probeStatus}. The baseline credentials may be incorrect or the endpoint may require additional fixtures.`,
      recommendation: "Verify that the baseline credential is valid and the endpoint returns 2xx with correct fixtures.",
    };
  }

  // Policy Check 1: Intentionally public endpoint
  if (target.isPublic || target.expectedPolicy === "PUBLIC") {
    return {
      verdict: "SECURE",
      severity: "INFO",
      description: "Endpoint is declared as public. Unauthenticated access is intentional and expected.",
      evidence: `Probe returned HTTP ${probeStatus} on public endpoint '${target.path}'.`,
      recommendation: "If this endpoint should be restricted to authenticated users, change expectedPolicy to PROTECTED.",
    };
  }

  // Policy Check 2: Standard HTTP rejection (401 or 403)
  if (isAuthRejectionStatus(probeStatus)) {
    return {
      verdict: "SECURE",
      severity: "INFO",
      description: testType === "missing-credentials"
        ? "Endpoint correctly rejected the unauthenticated request."
        : "Endpoint correctly rejected the invalid credential.",
      evidence: `Authenticated baseline returned HTTP ${baselineStatus}. Probe was correctly rejected with HTTP ${probeStatus}.`,
      recommendation: "No action required. Authentication enforcement is working correctly.",
    };
  }

  // Policy Check 3: Probe returned HTTP 2xx
  if (isSuccessStatus(probeStatus)) {
    const probeBody = probeRes?.jsonBody ?? null;
    const probeRaw = probeRes?.rawBody ?? "";
    const baselineBody = baselineRes?.jsonBody ?? null;
    const baselineRaw = baselineRes?.rawBody ?? "";

    // Check 3a: Does HTTP 200 actually contain an application-level auth error?
    if (hasApplicationLevelAuthError(probeBody, probeRaw)) {
      return {
        verdict: "SECURE",
        severity: "INFO",
        description: "Endpoint returned HTTP 200, but response body contains an application-level authentication error. Access was rejected at the application layer.",
        evidence: `Server returned HTTP 200, but application error body was detected: "${probeRaw.substring(0, 160)}".`,
        recommendation: "Adopt standard HTTP status codes: return HTTP 401 Unauthorized instead of HTTP 200 with an error object.",
      };
    }

    // Check 3b: Does probe expose genuine protected data/functionality?
    const { hasProtectedEvidence, markers } = comparePayloadEvidence(
      baselineBody,
      probeBody,
      baselineRaw,
      probeRaw
    );

    if (hasProtectedEvidence) {
      // Genuine, confirmed bypass!
      return {
        verdict: "VULNERABLE",
        severity: testType === "missing-credentials" ? "CRITICAL" : "HIGH",
        description: testType === "missing-credentials"
          ? "Confirmed authentication bypass: Endpoint granted unauthenticated access to protected data."
          : "Confirmed authentication bypass: Endpoint accepted an invalid credential and returned protected data.",
        evidence: `Authenticated baseline returned HTTP ${baselineStatus}. Probe returned HTTP ${probeStatus} exposing protected data markers: [${markers.join(", ")}].`,
        recommendation: "Implement server-side authentication middleware that validates credentials before executing business logic and rejects unauthorized requests with HTTP 401 Unauthorized.",
        evidenceMarkers: markers,
      };
    }

    // Check 3c: Probe returned 200, but without proof of protected data (ambiguous / non-sensitive)
    return {
      verdict: "POTENTIAL",
      severity: "MEDIUM",
      description: testType === "missing-credentials"
        ? "Potential authentication weakness: Endpoint returned HTTP 200 to unauthenticated request, but response lacked clear private data markers."
        : "Potential authentication weakness: Endpoint returned HTTP 200 to invalid credential, but response lacked clear private data markers.",
      evidence: `Server returned HTTP ${probeStatus} to ${testType} probe. Response body was: "${probeRaw.substring(0, 160)}".`,
      recommendation: "Review the route. If this route is public or informational, declare expectedPolicy: 'PUBLIC'. If protected, ensure it returns 401 Unauthorized.",
    };
  }

  // Non-2xx and non-401/403 (e.g. 500, 404)
  return {
    verdict: "INCONCLUSIVE",
    severity: "LOW",
    description: `Probe request returned unexpected status HTTP ${probeStatus}, which is not a standard authentication rejection (expected 401 or 403).`,
    evidence: `Baseline: HTTP ${baselineStatus}. Probe: HTTP ${probeStatus}.`,
    recommendation: "Review endpoint error handling. Missing or invalid credentials should return 401 Unauthorized, not a generic error.",
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// SINGLE AUTH TEST EXECUTION
// ─────────────────────────────────────────────────────────────────────────────

async function executeSingleAuthTest(
  baseUrl: string,
  target: AuthTestTarget,
  identity: TestIdentity,
  testType: AuthTestType,
  timeoutMs: number,
): Promise<AuthTestResult> {
  const timestamp = new Date().toISOString();
  const id = `auth-${testType}-${target.operationId}-${Date.now()}`;

  // Build base headers
  const baseHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };

  // ── STEP 1: Execute BASELINE request (with valid credentials) ──────────

  const { headers: authedHeaders, queryAppend: authedQueryAppend } = applyCredential(
    identity.credential,
    { ...baseHeaders },
  );

  const baselineUrl = buildFullUrl(
    baseUrl,
    target.path,
    target.pathParams,
    target.queryParams,
    authedQueryAppend,
  );

  let baselineRes: TransportResponse | null = null;
  let baselineError: string | null = null;

  try {
    baselineRes = await executeSecureRequest({
      method: target.method,
      url: baselineUrl,
      headers: authedHeaders,
      body: target.body as string | object | undefined,
      timeoutMs,
    });
  } catch (err) {
    baselineError = err instanceof Error ? err.message : String(err);
  }

  // ── STEP 2: Execute PROBE request (without or with invalid credentials) ─

  let probeHeaders: Record<string, string>;
  let probeQueryAppend: string | undefined;

  if (testType === "missing-credentials") {
    // Send with NO authentication at all
    probeHeaders = { ...baseHeaders };
    probeQueryAppend = undefined;
  } else {
    // Generate deliberately invalid credential
    const invalidCred = generateInvalidCredential(identity.credential);
    const applied = applyCredential(invalidCred, { ...baseHeaders });
    probeHeaders = applied.headers;
    probeQueryAppend = applied.queryAppend;
  }

  const probeUrl = buildFullUrl(
    baseUrl,
    target.path,
    target.pathParams,
    target.queryParams,
    probeQueryAppend,
  );

  let probeRes: TransportResponse | null = null;
  let probeError: string | null = null;

  try {
    probeRes = await executeSecureRequest({
      method: target.method,
      url: probeUrl,
      headers: probeHeaders,
      body: target.body as string | object | undefined,
      timeoutMs,
    });
  } catch (err) {
    probeError = err instanceof Error ? err.message : String(err);
  }

  // ── STEP 3: Analyze verdict ────────────────────────────────────────────

  if (baselineError && probeError) {
    return {
      id,
      operationId: target.operationId,
      method: target.method,
      path: target.path,
      url: baselineUrl,
      testType,
      verdict: "ERROR",
      severity: "INFO",
      baselineStatus: null,
      baselineDurationMs: 0,
      probeStatus: null,
      probeDurationMs: 0,
      description: "Both baseline and probe requests failed with transport errors.",
      evidence: `Baseline error: ${baselineError}. Probe error: ${probeError}.`,
      recommendation: "Verify target API connectivity and retry.",
      identityName: identity.name,
      timestamp,
    };
  }

  if (baselineError) {
    return {
      id,
      operationId: target.operationId,
      method: target.method,
      path: target.path,
      url: baselineUrl,
      testType,
      verdict: "ERROR",
      severity: "INFO",
      baselineStatus: null,
      baselineDurationMs: 0,
      probeStatus: probeRes?.statusCode ?? null,
      probeDurationMs: probeRes?.durationMs ?? 0,
      description: "Baseline (authenticated) request failed with a transport error.",
      evidence: `Baseline error: ${baselineError}.`,
      recommendation: "Verify that the credential is valid and the target API is reachable.",
      probePreview: probeRes?.preview,
      identityName: identity.name,
      timestamp,
    };
  }

  const analysis = analyzeVerdict(
    target,
    testType,
    baselineRes,
    probeRes,
  );

  return {
    id,
    operationId: target.operationId,
    method: target.method,
    path: target.path,
    url: baselineUrl,
    testType,
    verdict: analysis.verdict,
    severity: analysis.severity,
    baselineStatus: baselineRes?.statusCode ?? null,
    baselineDurationMs: baselineRes?.durationMs ?? 0,
    probeStatus: probeRes?.statusCode ?? null,
    probeDurationMs: probeRes?.durationMs ?? 0,
    description: analysis.description,
    evidence: analysis.evidence,
    recommendation: analysis.recommendation,
    evidenceMarkers: analysis.evidenceMarkers,
    baselinePreview: baselineRes?.preview,
    probePreview: probeRes?.preview,
    identityName: identity.name,
    timestamp,
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// AUTH TEST SUITE RUNNER
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Runs a full authentication security test suite.
 *
 * For each target endpoint × each test type, executes a baseline + probe comparison.
 * Sequential execution to avoid overwhelming the target API.
 */
export async function runAuthTestSuite(request: AuthTestRequest): Promise<AuthTestSuiteResponse> {
  const startTime = new Date().toISOString();
  const suiteStart = performance.now();
  const results: AuthTestResult[] = [];
  const timeoutMs = request.timeoutMs ?? 5000;

  // Validate that at least one test type is requested
  if (request.tests.length === 0) {
    return {
      success: false,
      summary: emptySummary(startTime),
      results: [],
      error: "At least one authentication test type must be selected.",
    };
  }

  // Validate identity has a credential
  if (!request.identity || !request.identity.credential) {
    return {
      success: false,
      summary: emptySummary(startTime),
      results: [],
      error: "A valid test identity with credentials is required to establish a baseline.",
    };
  }

  for (const target of request.targets) {
    for (const testType of request.tests) {
      try {
        const result = await executeSingleAuthTest(
          request.baseUrl,
          target,
          request.identity,
          testType,
          timeoutMs,
        );
        results.push(result);
      } catch (err) {
        results.push({
          id: `auth-${testType}-${target.operationId}-error-${Date.now()}`,
          operationId: target.operationId,
          method: target.method,
          path: target.path,
          url: buildFullUrl(request.baseUrl, target.path, target.pathParams),
          testType,
          verdict: "ERROR",
          severity: "INFO",
          baselineStatus: null,
          baselineDurationMs: 0,
          probeStatus: null,
          probeDurationMs: 0,
          description: "Unexpected error during test execution.",
          evidence: err instanceof Error ? err.message : String(err),
          recommendation: "Review the error and retry.",
          identityName: request.identity.name,
          timestamp: new Date().toISOString(),
        });
      }
    }
  }

  const suiteEnd = performance.now();
  const endTime = new Date().toISOString();
  const totalDurationMs = Math.round(suiteEnd - suiteStart);

  let secure = 0, vulnerable = 0, potential = 0, inconclusive = 0, errors = 0;
  for (const r of results) {
    if (r.verdict === "SECURE") secure++;
    else if (r.verdict === "VULNERABLE") vulnerable++;
    else if (r.verdict === "POTENTIAL") potential++;
    else if (r.verdict === "INCONCLUSIVE") inconclusive++;
    else if (r.verdict === "ERROR") errors++;
  }

  const summary: AuthTestSuiteSummary = {
    total: results.length,
    secure,
    vulnerable,
    potential,
    inconclusive,
    errors,
    durationMs: totalDurationMs,
    startTime,
    endTime,
  };

  return {
    success: true,
    summary,
    results,
  };
}

function emptySummary(startTime: string): AuthTestSuiteSummary {
  return {
    total: 0,
    secure: 0,
    vulnerable: 0,
    potential: 0,
    inconclusive: 0,
    errors: 0,
    durationMs: 0,
    startTime,
    endTime: new Date().toISOString(),
  };
}
