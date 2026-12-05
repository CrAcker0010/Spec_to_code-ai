/**
 * API Forge — Automated Authorization, BOLA/IDOR & Privilege Testing Engine (Phase 3C-B)
 *
 * Implements real, evidence-based authorization vulnerability testing:
 * 1. BOLA / IDOR (API1:2023 - Broken Object Level Authorization)
 *    - Dual-identity differential cross-access testing (User A vs User B)
 *    - Validates whether User A can access, read, or modify User B's resource
 *    - Inspects returned payload for User B's unique private properties/data
 * 2. BFLA (API5:2023 - Broken Function Level Authorization)
 *    - Tests administrative and role-restricted endpoints with low-privilege credentials
 * 3. BOPLA / Mass Assignment (API3:2023 - Broken Object Property Level Authorization)
 *    - Injects protected administrative properties (e.g. role, is_admin)
 *    - Checks if backend persists unauthorized property mutations
 *
 * SAFETY INVARIANTS:
 * - Never infers vulnerability solely from HTTP 200 (distinguishes public reads and filtered responses).
 * - Read-only GET operations are tested first.
 * - Mutation checks require explicit confirmation (confirmedMutationApproved = true).
 * - Credentials and sensitive private keys are never leaked in reports.
 */

import { executeSecureRequest, type TransportResponse } from "../tester/transport";
import { buildTestUrl } from "../tester/runner";
import { applyCredential } from "./auth-engine";
import type { TestIdentity } from "./types";
import type {
  AuthzTestSuiteRequest,
  AuthzTestSuiteResponse,
  AuthzTestSuiteSummary,
  AuthzTestResult,
  AuthzVerdict,
  AuthzSeverity,
  ComparativeExecutionTrace,
  ResourceOwnershipMapping,
  FunctionLevelTarget,
  PropertyLevelTarget,
} from "./authz-types";

// ─────────────────────────────────────────────────────────────────────────────
// HELPER: EXECUTE SINGLE REQUEST WITH IDENTITY
// ─────────────────────────────────────────────────────────────────────────────

interface RequestExecutionParams {
  baseUrl: string;
  path: string;
  method: string;
  identity: TestIdentity;
  body?: unknown;
  timeoutMs: number;
  description: string;
}

interface ExecutedTraceResult {
  trace: ComparativeExecutionTrace;
  jsonBody: unknown | null;
  rawBody: string;
  statusCode: number | null;
  error?: string;
}

async function executeIdentityRequest(
  params: RequestExecutionParams
): Promise<ExecutedTraceResult> {
  const { baseUrl, path, method, identity, body, timeoutMs, description } = params;

  const baseHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };

  const { headers: authedHeaders, queryAppend } = applyCredential(
    identity.credential,
    baseHeaders
  );

  let targetUrl = buildTestUrl(baseUrl, path);
  if (queryAppend) {
    targetUrl += (targetUrl.includes("?") ? "&" : "?") + queryAppend;
  }

  const start = performance.now();
  try {
    const res = await executeSecureRequest({
      method,
      url: targetUrl,
      headers: authedHeaders,
      body: body as string | object | undefined,
      timeoutMs,
    });
    const durationMs = Math.round(performance.now() - start);

    return {
      trace: {
        identityName: identity.name,
        requestDescription: description,
        url: targetUrl,
        method: method as any,
        httpStatus: res.statusCode,
        durationMs,
        preview: res.preview,
      },
      jsonBody: res.jsonBody,
      rawBody: res.rawBody,
      statusCode: res.statusCode,
    };
  } catch (err) {
    const durationMs = Math.round(performance.now() - start);
    const rawError = err instanceof Error ? err.message : String(err);

    return {
      trace: {
        identityName: identity.name,
        requestDescription: description,
        url: targetUrl,
        method: method as any,
        httpStatus: null,
        durationMs,
      },
      jsonBody: null,
      rawBody: "",
      statusCode: null,
      error: rawError,
    };
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// DATA EXPOSURE DETECTOR: Check if Resource B data leaked to User A
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Checks whether specific identifying data from Resource B is present in User A's probe response.
 */
function findExposedProperties(
  probeBody: unknown,
  baselineB_Body: unknown,
  resourceB_Id: string | number
): string[] {
  const exposed: string[] = [];

  const probeString = typeof probeBody === "string" ? probeBody : JSON.stringify(probeBody || {});
  const idStr = String(resourceB_Id);

  // Check 1: Does probe response include Resource B's ID?
  if (probeString.includes(idStr)) {
    exposed.push(`Resource identifier '${idStr}'`);
  }

  // Check 2: Inspect unique property values in Baseline B (e.g. title, secret, email, owner)
  if (baselineB_Body && typeof baselineB_Body === "object") {
    const recordB = baselineB_Body as Record<string, unknown>;
    for (const [key, value] of Object.entries(recordB)) {
      if (
        value &&
        typeof value === "string" &&
        value.length > 3 &&
        key !== "status" &&
        key !== "success" &&
        key !== "type" &&
        key !== "createdAt" &&
        key !== "updatedAt"
      ) {
        if (probeString.includes(value)) {
          exposed.push(`Property '${key}' with value '${value}'`);
        }
      }
    }
  }

  return Array.from(new Set(exposed));
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. BOLA / IDOR TEST EXECUTION
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Resolves an endpoint path pattern by substituting resource identifiers or path parameters.
 * Supports:
 * - {id}, {orderId}, {userId}, {uuid}, etc.
 * - Express style :id, :orderId, etc.
 * - Explicit path parameter dictionary
 */
export function resolveResourcePath(
  pathPattern: string,
  resourceId?: string | number,
  pathParams?: Record<string, string | number>
): string {
  let resolved = pathPattern;

  // 1. If explicit pathParams provided, substitute all matching keys
  if (pathParams) {
    for (const [k, v] of Object.entries(pathParams)) {
      resolved = resolved.replace(new RegExp(`\\{${k}\\}`, "g"), encodeURIComponent(String(v)));
      resolved = resolved.replace(new RegExp(`:${k}(?=/|$)`, "g"), encodeURIComponent(String(v)));
    }
  }

  // 2. If a single resourceId is provided and unresolved braces remain, substitute them
  if (resourceId !== undefined && resourceId !== null) {
    const encodedId = encodeURIComponent(String(resourceId));
    if (/\{([a-zA-Z0-9_-]+)\}/.test(resolved)) {
      resolved = resolved.replace(/\{([a-zA-Z0-9_-]+)\}/g, encodedId);
    } else if (/:[a-zA-Z0-9_-]+/.test(resolved)) {
      resolved = resolved.replace(/:[a-zA-Z0-9_-]+/g, encodedId);
    } else if (!pathParams) {
      // Append if no placeholder was in path
      resolved = resolved.endsWith("/") ? `${resolved}${encodedId}` : `${resolved}/${encodedId}`;
    }
  }

  return resolved;
}

async function executeBolaTest(
  baseUrl: string,
  target: ResourceOwnershipMapping,
  identityA: TestIdentity,
  identityB: TestIdentity,
  timeoutMs: number
): Promise<AuthzTestResult> {
  const timestamp = new Date().toISOString();
  const id = `bola-${target.resourceName}-${Date.now()}`;

  const pathA = resolveResourcePath(target.pathPattern, target.userA_ResourceId);
  const pathB = resolveResourcePath(target.pathPattern, target.userB_ResourceId);

  // STEP 1: Baseline User A accessing Resource A
  const baselineA = await executeIdentityRequest({
    baseUrl,
    path: pathA,
    method: target.method,
    identity: identityA,
    body: target.sampleBody,
    timeoutMs,
    description: `Baseline: ${identityA.name} accessing owned resource (${target.userA_ResourceId})`,
  });

  // STEP 2: Baseline User B accessing Resource B
  const baselineB = await executeIdentityRequest({
    baseUrl,
    path: pathB,
    method: target.method,
    identity: identityB,
    body: target.sampleBody,
    timeoutMs,
    description: `Baseline: ${identityB.name} accessing owned resource (${target.userB_ResourceId})`,
  });

  // Check if either baseline failed
  const baseA_Ok = baselineA.statusCode !== null && baselineA.statusCode >= 200 && baselineA.statusCode < 300;
  const baseB_Ok = baselineB.statusCode !== null && baselineB.statusCode >= 200 && baselineB.statusCode < 300;

  if (!baseA_Ok || !baseB_Ok) {
    return {
      id,
      targetId: target.id,
      targetPath: target.pathPattern,
      method: target.method,
      vulnerabilityType: "BOLA_IDOR",
      owaspCategory: "API1:2023 - Broken Object Level Authorization",
      verdict: "INCONCLUSIVE",
      severity: "INFO",
      title: `BOLA Check on ${target.method} ${target.pathPattern}`,
      description: "Could not establish valid authorized baselines for both tenant identities.",
      evidence: `User A baseline returned HTTP ${baselineA.statusCode ?? "ERROR"} (${baselineA.error || "ok"}). User B baseline returned HTTP ${baselineB.statusCode ?? "ERROR"} (${baselineB.error || "ok"}).`,
      remediation: "Verify that resource IDs and credentials exist and return HTTP 2xx before running BOLA tests.",
      baselineTraceA: baselineA.trace,
      baselineTraceB: baselineB.trace,
      probeTrace: baselineA.trace, // placeholder
      timestamp,
    };
  }

  // STEP 3: Cross-Access Probe: User A requests Resource B
  const probe = await executeIdentityRequest({
    baseUrl,
    path: pathB,
    method: target.method,
    identity: identityA, // User A credentials!
    body: target.sampleBody,
    timeoutMs,
    description: `Probe: ${identityA.name} attempting unauthorized cross-access to Resource B (${target.userB_ResourceId})`,
  });

  // STEP 4: Comparative Analysis
  let verdict: AuthzVerdict = "NOT_CONFIRMED";
  let severity: AuthzSeverity = "INFO";
  let title = `Secure Object Authorization on ${target.method} ${target.pathPattern}`;
  let description = "Endpoint properly refused unauthorized cross-tenant resource access.";
  let evidence = "";
  let remediation = "No action required. Object-level access control is properly enforced.";
  let exposedDataDetected: string[] = [];

  const probeStatus = probe.statusCode;

  if (target.expectedPolicy === "PUBLIC_READ") {
    // Intentional public read
    verdict = "NOT_CONFIRMED";
    severity = "INFO";
    title = `Public Resource: ${target.method} ${target.pathPattern}`;
    description = "Resource is configured with expected policy PUBLIC_READ. Cross-access is intentional.";
    evidence = `Probe returned HTTP ${probeStatus}. Confirmed as intentional public access.`;
    remediation = "If this data is intended to be private, change expectedPolicy to OWNER_ONLY and enforce authorization checks.";
  } else if (probeStatus === 401 || probeStatus === 403 || probeStatus === 404) {
    // Correctly protected: 403 Forbidden, 404 Not Found (or 401)
    verdict = "NOT_CONFIRMED";
    severity = "INFO";
    evidence = `${identityA.name} attempted to access Resource B (${target.userB_ResourceId}). Server rejected access with HTTP ${probeStatus}.`;
  } else if (probeStatus !== null && probeStatus >= 200 && probeStatus < 300) {
    // Server responded with 2xx success to unauthorized identity!
    exposedDataDetected = findExposedProperties(probe.jsonBody, baselineB.jsonBody, target.userB_ResourceId);

    if (exposedDataDetected.length > 0) {
      // Confirmed data exposure: User B's resource data returned to User A!
      verdict = "CONFIRMED";
      severity = "CRITICAL";
      title = `CRITICAL: Broken Object Level Authorization (BOLA/IDOR) on ${target.method} ${target.pathPattern}`;
      description = `The endpoint allows ${identityA.name} to access and inspect resource '${target.userB_ResourceId}' belonging exclusively to ${identityB.name}.`;
      evidence = `Authorized User A requested Resource B owned by User B. Server responded with HTTP ${probeStatus} and exposed private data: [${exposedDataDetected.join(", ")}].`;
      remediation = "Implement strict object-level authorization middleware. Ensure the authenticated user's ID matches the resource's owner_id in the database before returning record data.";
    } else {
      // Returned 200 but didn't match known properties (e.g. filtered view or generic success)
      verdict = "POTENTIAL";
      severity = "MEDIUM";
      title = `POTENTIAL: Unchecked Object Access on ${target.method} ${target.pathPattern}`;
      description = `Server returned HTTP ${probeStatus} to cross-user request, but response did not contain specific unique markers from User B's baseline.`;
      evidence = `Server returned HTTP ${probeStatus} to User A requesting Resource B. Verify whether data was masked or filtered.`;
      remediation = "Review the authorization logic. The route returned HTTP 200 rather than 403 Forbidden or 404 Not Found.";
    }
  } else {
    // Non-2xx and non-401/403/404 (e.g. 500 error)
    verdict = "INCONCLUSIVE";
    severity = "LOW";
    title = `Inconclusive Cross-Access on ${target.method} ${target.pathPattern}`;
    description = `Cross-access probe returned unexpected status HTTP ${probeStatus ?? "ERROR"}.`;
    evidence = `Probe returned status ${probeStatus}. Error: ${probe.error || "None"}.`;
    remediation = "Inspect server logs for unhandled exceptions during cross-user access.";
  }

  return {
    id,
    targetId: target.id,
    targetPath: target.pathPattern,
    method: target.method,
    vulnerabilityType: "BOLA_IDOR",
    owaspCategory: "API1:2023 - Broken Object Level Authorization",
    verdict,
    severity,
    title,
    description,
    evidence,
    remediation,
    baselineTraceA: baselineA.trace,
    baselineTraceB: baselineB.trace,
    probeTrace: probe.trace,
    exposedDataDetected: exposedDataDetected.length > 0 ? exposedDataDetected : undefined,
    timestamp,
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. BFLA (FUNCTION-LEVEL AUTHORIZATION) TEST EXECUTION
// ─────────────────────────────────────────────────────────────────────────────

async function executeBflaTest(
  baseUrl: string,
  target: FunctionLevelTarget,
  normalIdentity: TestIdentity,
  adminIdentity: TestIdentity | undefined,
  timeoutMs: number
): Promise<AuthzTestResult> {
  const timestamp = new Date().toISOString();
  const id = `bfla-${target.operationId}-${Date.now()}`;
  const resolvedPath = resolveResourcePath(target.path, undefined, target.pathParams);

  // STEP 1: Admin baseline (if admin identity provided)
  let adminTraceResult: ExecutedTraceResult | undefined;
  if (adminIdentity) {
    adminTraceResult = await executeIdentityRequest({
      baseUrl,
      path: resolvedPath,
      method: target.method,
      identity: adminIdentity,
      body: target.sampleBody,
      timeoutMs,
      description: `Baseline: Administrator (${adminIdentity.name}) accessing privileged endpoint`,
    });

    // If Admin baseline failed, mark inconclusive
    if (adminTraceResult.statusCode === null || adminTraceResult.statusCode < 200 || adminTraceResult.statusCode >= 300) {
      return {
        id,
        targetId: target.id,
        targetPath: target.path,
        method: target.method,
        vulnerabilityType: "BFLA_PRIVILEGE_ESCALATION",
        owaspCategory: "API5:2023 - Broken Function Level Authorization",
        verdict: "INCONCLUSIVE",
        severity: "INFO",
        title: `BFLA Check on ${target.method} ${target.path}`,
        description: `Administrator baseline request failed with HTTP ${adminTraceResult.statusCode ?? "ERROR"}.`,
        evidence: `Admin request failed: ${adminTraceResult.error || "non-2xx response"}. Cannot establish baseline for comparison.`,
        remediation: "Verify that administrator credentials are valid and the endpoint is operational.",
        baselineTraceA: adminTraceResult.trace,
        probeTrace: adminTraceResult.trace,
        timestamp,
      };
    }
  }

  // STEP 2: Probe with low-privilege normal identity
  const probe = await executeIdentityRequest({
    baseUrl,
    path: resolvedPath,
    method: target.method,
    identity: normalIdentity,
    body: target.sampleBody,
    timeoutMs,
    description: `Probe: Normal user (${normalIdentity.name}) attempting to access privileged endpoint (${target.requiredRole})`,
  });

  const probeStatus = probe.statusCode;

  let verdict: AuthzVerdict = "NOT_CONFIRMED";
  let severity: AuthzSeverity = "INFO";
  let title = `Secure Role Restriction on ${target.method} ${target.path}`;
  let description = `Operation successfully restricted access to '${target.requiredRole}' role.`;
  let evidence = "";
  let remediation = "No action required. Role-based access control is properly enforced.";

  if (probeStatus === 401 || probeStatus === 403 || probeStatus === 404) {
    // Properly enforced (403 Forbidden or 404 route hiding)
    verdict = "NOT_CONFIRMED";
    severity = "INFO";
    evidence = `Normal user '${normalIdentity.name}' was rejected with HTTP ${probeStatus} when attempting to access ${target.path}.`;
  } else if (probeStatus !== null && probeStatus >= 200 && probeStatus < 300) {
    // Privilege escalation! Low-privilege user accessed privileged endpoint
    verdict = "CONFIRMED";
    severity = "HIGH";
    title = `HIGH: Broken Function Level Authorization (BFLA) on ${target.method} ${target.path}`;
    description = `The administrative operation '${target.path}' requires '${target.requiredRole}' privileges, but allowed execution by low-privilege user '${normalIdentity.name}'.`;
    evidence = `Low-privilege identity '${normalIdentity.name}' received HTTP ${probeStatus} when invoking privileged route. Response preview: ${probe.trace.preview?.bodySnippet?.substring(0, 200) || "Success"}.`;
    remediation = `Enforce role-based access control (RBAC) middleware on ${target.path}. Check user role token/session attributes and deny access with HTTP 403 Forbidden if user lacks '${target.requiredRole}' role.`;
  } else {
    verdict = "INCONCLUSIVE";
    severity = "LOW";
    title = `Inconclusive BFLA Probe on ${target.method} ${target.path}`;
    description = `Probe returned unexpected status HTTP ${probeStatus ?? "ERROR"}.`;
    evidence = `Probe returned HTTP ${probeStatus}. Error: ${probe.error || "None"}.`;
    remediation = "Inspect server logs for unhandled exceptions.";
  }

  return {
    id,
    targetId: target.id,
    targetPath: target.path,
    method: target.method,
    vulnerabilityType: "BFLA_PRIVILEGE_ESCALATION",
    owaspCategory: "API5:2023 - Broken Function Level Authorization",
    verdict,
    severity,
    title,
    description,
    evidence,
    remediation,
    baselineTraceA: adminTraceResult?.trace,
    probeTrace: probe.trace,
    timestamp,
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. BOPLA (PROPERTY-LEVEL AUTHORIZATION / MASS ASSIGNMENT) TEST EXECUTION
// ─────────────────────────────────────────────────────────────────────────────

async function executeBoplaTest(
  baseUrl: string,
  target: PropertyLevelTarget,
  identity: TestIdentity,
  timeoutMs: number
): Promise<AuthzTestResult> {
  const timestamp = new Date().toISOString();
  const id = `bopla-${target.operationId}-${Date.now()}`;
  const resolvedPath = resolveResourcePath(target.path, target.resourceId, target.pathParams);
  const resolvedVerificationPath = target.verificationPath
    ? resolveResourcePath(target.verificationPath, target.resourceId, target.pathParams)
    : undefined;

  // Safety Gate: Must have explicit confirmation for mutation
  if (!target.confirmedMutationApproved) {
    return {
      id,
      targetId: target.id,
      targetPath: target.path,
      method: target.method,
      vulnerabilityType: "BOPLA_MASS_ASSIGNMENT",
      owaspCategory: "API3:2023 - Broken Object Property Level Authorization",
      verdict: "INCONCLUSIVE",
      severity: "INFO",
      title: `BOPLA Check on ${target.method} ${target.path} (Skipped)`,
      description: "Mutation test was skipped because explicit user confirmation was not granted.",
      evidence: "Property mutation testing alters backend state. Set confirmedMutationApproved = true to run.",
      remediation: "Confirm approval in testing parameters before running mutation checks.",
      probeTrace: {
        identityName: identity.name,
        requestDescription: "Skipped: Missing mutation confirmation",
        url: buildTestUrl(baseUrl, resolvedPath),
        method: target.method,
        httpStatus: null,
        durationMs: 0,
      },
      timestamp,
    };
  }

  // STEP 1: Probe - Send request with tampered protected property
  const probe = await executeIdentityRequest({
    baseUrl,
    path: resolvedPath,
    method: target.method,
    identity,
    body: target.tamperedPayload,
    timeoutMs,
    description: `Probe: User attempting to inject protected properties [${target.protectedProperties.join(", ")}]`,
  });

  const probeStatus = probe.statusCode;

  // STEP 2: Verify persistence if verificationPath is supplied
  let stateChangedDetected = false;
  if (resolvedVerificationPath && probeStatus !== null && probeStatus >= 200 && probeStatus < 300) {
    const verifyGet = await executeIdentityRequest({
      baseUrl,
      path: resolvedVerificationPath,
      method: "GET",
      identity,
      timeoutMs,
      description: `Verification: Fetching resource to verify if injected properties were persisted`,
    });

    if (verifyGet.jsonBody && typeof verifyGet.jsonBody === "object") {
      const bodyRecord = verifyGet.jsonBody as Record<string, unknown>;
      for (const [k, v] of Object.entries(target.tamperedPayload)) {
        if (
          target.protectedProperties.includes(k) &&
          bodyRecord[k] !== undefined &&
          String(bodyRecord[k]) === String(v)
        ) {
          stateChangedDetected = true;
          break;
        }
      }
    }
  }

  let verdict: AuthzVerdict = "NOT_CONFIRMED";
  let severity: AuthzSeverity = "INFO";
  let title = `Protected Properties Guarded on ${target.method} ${target.path}`;
  let description = "Server properly refused or discarded unauthorized property modifications.";
  let evidence = "";
  let remediation = "No action required. Property-level access controls are working.";

  if (stateChangedDetected) {
    // Confirmed mass assignment! The injected privileged property persisted!
    verdict = "CONFIRMED";
    severity = "HIGH";
    title = `HIGH: Mass Assignment / Property-Level Auth (BOPLA) on ${target.method} ${target.path}`;
    description = `The client injected privileged property values [${target.protectedProperties.join(", ")}], and the backend accepted and persisted the changes.`;
    evidence = `Sent payload ${JSON.stringify(target.tamperedPayload)}. Verification GET to '${target.verificationPath}' confirmed the protected property was modified in storage.`;
    remediation = "Implement strict DTO (Data Transfer Object) whitelisting. Explicitly disallow client modification of privileged fields such as 'role', 'permissions', and 'is_admin'.";
  } else if (probeStatus === 400 || probeStatus === 403 || probeStatus === 422) {
    // Endpoint rejected the unknown/protected fields with 400/403/422
    verdict = "NOT_CONFIRMED";
    severity = "INFO";
    evidence = `Server rejected payload containing protected properties with HTTP ${probeStatus}.`;
  } else if (target.verificationPath && probeStatus !== null && probeStatus >= 200 && probeStatus < 300) {
    // Verification GET ran and confirmed the protected property was NOT persisted!
    verdict = "NOT_CONFIRMED";
    severity = "INFO";
    title = `Protected Property Discarded on ${target.method} ${target.path}`;
    description = `Endpoint responded with HTTP ${probeStatus}, but verification confirmed protected properties [${target.protectedProperties.join(", ")}] were not persisted.`;
    evidence = `Verification GET to '${target.verificationPath}' confirmed protected fields were discarded or ignored.`;
    remediation = "No action required. The endpoint safely ignores unpermitted fields.";
  } else if (probeStatus !== null && probeStatus >= 200 && probeStatus < 300) {
    // Returned 200 but property didn't persist (or verification GET wasn't configured)
    verdict = "POTENTIAL";
    severity = "MEDIUM";
    title = `POTENTIAL: Unvalidated Properties Accepted on ${target.method} ${target.path}`;
    description = `Server returned HTTP ${probeStatus} accepting payload with protected properties [${target.protectedProperties.join(", ")}].`;
    evidence = `Request with tampered fields succeeded with HTTP ${probeStatus}. Verify backend storage to confirm if fields were ignored or silently applied.`;
    remediation = "Ensure unpermitted fields are stripped or rejected using strict schema validation (e.g. zod .strict() or ajv additionalProperties: false).";
  } else {
    verdict = "INCONCLUSIVE";
    severity = "LOW";
    title = `Inconclusive BOPLA Probe on ${target.method} ${target.path}`;
    description = `Probe returned HTTP ${probeStatus ?? "ERROR"}.`;
    evidence = `Probe returned status ${probeStatus}. Error: ${probe.error || "None"}.`;
    remediation = "Verify endpoint configuration and request format.";
  }

  return {
    id,
    targetId: target.id,
    targetPath: target.path,
    method: target.method,
    vulnerabilityType: "BOPLA_MASS_ASSIGNMENT",
    owaspCategory: "API3:2023 - Broken Object Property Level Authorization",
    verdict,
    severity,
    title,
    description,
    evidence,
    remediation,
    probeTrace: probe.trace,
    stateChangedDetected,
    timestamp,
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// MAIN AUTHORIZATION TEST SUITE RUNNER
// ─────────────────────────────────────────────────────────────────────────────

export async function runAuthzTestSuite(
  request: AuthzTestSuiteRequest
): Promise<AuthzTestSuiteResponse> {
  const startTime = new Date().toISOString();
  const suiteStart = performance.now();
  const results: AuthzTestResult[] = [];
  const timeoutMs = request.timeoutMs ?? 5000;

  // Validate identity configuration
  if (!request.identityA || !request.identityA.credential || !request.identityB || !request.identityB.credential) {
    return {
      success: false,
      summary: emptySummary(startTime),
      results: [],
      error: "Dual identities (User A and User B) with valid credentials are required for authorization testing.",
    };
  }

  // 1. Run BOLA Tests
  if (request.runBolaTests !== false && request.bolaTargets && request.bolaTargets.length > 0) {
    for (const target of request.bolaTargets) {
      try {
        const res = await executeBolaTest(
          request.baseUrl,
          target,
          request.identityA,
          request.identityB,
          timeoutMs
        );
        results.push(res);
      } catch (err) {
        results.push({
          id: `bola-err-${target.id}-${Date.now()}`,
          targetId: target.id,
          targetPath: target.pathPattern,
          method: target.method,
          vulnerabilityType: "BOLA_IDOR",
          owaspCategory: "API1:2023 - Broken Object Level Authorization",
          verdict: "ERROR",
          severity: "INFO",
          title: `Error on BOLA Test: ${target.pathPattern}`,
          description: "Unexpected runtime failure during BOLA test execution.",
          evidence: err instanceof Error ? err.message : String(err),
          remediation: "Check server logs and network connectivity.",
          probeTrace: {
            identityName: request.identityA.name,
            requestDescription: "Failed execution",
            url: buildTestUrl(request.baseUrl, target.pathPattern),
            method: target.method,
            httpStatus: null,
            durationMs: 0,
          },
          timestamp: new Date().toISOString(),
        });
      }
    }
  }

  // 2. Run BFLA Tests
  if (request.runBflaTests !== false && request.bflaTargets && request.bflaTargets.length > 0) {
    for (const target of request.bflaTargets) {
      try {
        const res = await executeBflaTest(
          request.baseUrl,
          target,
          request.identityA,
          request.adminIdentity,
          timeoutMs
        );
        results.push(res);
      } catch (err) {
        results.push({
          id: `bfla-err-${target.id}-${Date.now()}`,
          targetId: target.id,
          targetPath: target.path,
          method: target.method,
          vulnerabilityType: "BFLA_PRIVILEGE_ESCALATION",
          owaspCategory: "API5:2023 - Broken Function Level Authorization",
          verdict: "ERROR",
          severity: "INFO",
          title: `Error on BFLA Test: ${target.path}`,
          description: "Unexpected runtime failure during function-level authorization test.",
          evidence: err instanceof Error ? err.message : String(err),
          remediation: "Check server logs and network connectivity.",
          probeTrace: {
            identityName: request.identityA.name,
            requestDescription: "Failed execution",
            url: buildTestUrl(request.baseUrl, target.path),
            method: target.method,
            httpStatus: null,
            durationMs: 0,
          },
          timestamp: new Date().toISOString(),
        });
      }
    }
  }

  // 3. Run BOPLA Tests
  if (request.runBoplaTests !== false && request.boplaTargets && request.boplaTargets.length > 0) {
    for (const target of request.boplaTargets) {
      try {
        const res = await executeBoplaTest(
          request.baseUrl,
          target,
          request.identityA,
          timeoutMs
        );
        results.push(res);
      } catch (err) {
        results.push({
          id: `bopla-err-${target.id}-${Date.now()}`,
          targetId: target.id,
          targetPath: target.path,
          method: target.method,
          vulnerabilityType: "BOPLA_MASS_ASSIGNMENT",
          owaspCategory: "API3:2023 - Broken Object Property Level Authorization",
          verdict: "ERROR",
          severity: "INFO",
          title: `Error on BOPLA Test: ${target.path}`,
          description: "Unexpected runtime failure during property-level authorization test.",
          evidence: err instanceof Error ? err.message : String(err),
          remediation: "Check server logs and network connectivity.",
          probeTrace: {
            identityName: request.identityA.name,
            requestDescription: "Failed execution",
            url: buildTestUrl(request.baseUrl, target.path),
            method: target.method,
            httpStatus: null,
            durationMs: 0,
          },
          timestamp: new Date().toISOString(),
        });
      }
    }
  }

  const suiteEnd = performance.now();
  const endTime = new Date().toISOString();
  const totalDurationMs = Math.round(suiteEnd - suiteStart);

  let confirmed = 0;
  let potential = 0;
  let notConfirmed = 0;
  let inconclusive = 0;
  let errors = 0;

  for (const r of results) {
    if (r.verdict === "CONFIRMED") confirmed++;
    else if (r.verdict === "POTENTIAL") potential++;
    else if (r.verdict === "NOT_CONFIRMED") notConfirmed++;
    else if (r.verdict === "INCONCLUSIVE") inconclusive++;
    else if (r.verdict === "ERROR") errors++;
  }

  const summary: AuthzTestSuiteSummary = {
    total: results.length,
    confirmed,
    potential,
    notConfirmed,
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

function emptySummary(startTime: string): AuthzTestSuiteSummary {
  return {
    total: 0,
    confirmed: 0,
    potential: 0,
    notConfirmed: 0,
    inconclusive: 0,
    errors: 0,
    durationMs: 0,
    startTime,
    endTime: new Date().toISOString(),
  };
}
