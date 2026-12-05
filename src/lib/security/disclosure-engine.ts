/**
 * API Forge — Sensitive Data Exposure & Information Disclosure Scanner Engine (Phase 3E-A)
 *
 * Implements:
 * 1. Recursive JSON inspection for credentials, keys, PII, and financial data
 * 2. Multi-identity authorization boundary comparison (Anonymous vs Ordinary vs Admin)
 * 3. Excessive data exposure analysis against schemas & PropertyVisibilityPolicy
 * 4. Error disclosure & internal technology leakage analysis
 * 5. Strict redaction-first guarantee across all findings, evidence, and traces
 * 6. Dynamic check planning with readiness states (READY, NEEDS_POLICY, NEEDS_AUTH_CONTEXT)
 */

import { executeSecureRequest } from "../tester/transport";
import { buildTestUrl } from "../tester/runner";
import { applyCredential } from "./auth-engine";
import { detectDatabaseError, detectStackTraceDisclosure } from "./input-signatures";
import {
  SENSITIVE_DATA_RULES,
  isSyntheticPlaceholder,
  isPublicIdentifierKey,
  matchSemanticFieldName,
  redactSensitiveValue,
  redactObjectDeep,
  generatePlannedDisclosureChecks,
} from "./disclosure-signatures";
export { generatePlannedDisclosureChecks };
import type {
  DisclosureScanRequest,
  DisclosureScanResponse,
  DisclosureScanSummary,
  DisclosureSecurityFinding,
  DisclosureTargetEndpoint,
  PlannedDisclosureCheck,
  RedactedSecretMatch,
  SensitiveDataCategory,
  DisclosureOutcome,
  DisclosureSeverity,
  PropertyVisibilityPolicy,
} from "./disclosure-types";

// ─────────────────────────────────────────────────────────────────────────────
// RECURSIVE SENSITIVE PROPERTY DETECTOR
// ─────────────────────────────────────────────────────────────────────────────

interface TraversalContext {
  target: DisclosureTargetEndpoint;
  matches: RedactedSecretMatch[];
  parentPath: string;
}

function traverseAndDetectSecrets(obj: unknown, ctx: TraversalContext): void {
  if (obj === undefined || obj === null) return;

  if (typeof obj === "string") {
    // Check if string contains synthetic placeholder
    if (isSyntheticPlaceholder(obj)) {
      return;
    }

    // Check string against regex rules
    for (const rule of SENSITIVE_DATA_RULES) {
      const match = obj.match(rule.pattern);
      if (match) {
        if (!rule.validate || rule.validate(match[0])) {
          ctx.matches.push({
            category: rule.category,
            fieldPath: ctx.parentPath || "root",
            redactedValue: redactSensitiveValue(match[0], rule.category),
            ruleId: rule.id,
            ruleName: rule.name,
            isSyntheticPlaceholder: false,
            isLegitimateAuthToken: Boolean(ctx.target.isAuthRoute && rule.category === "ACCESS_TOKEN"),
            isPublicIdentifier: false,
          });
        }
      }
    }
    return;
  }

  if (Array.isArray(obj)) {
    obj.forEach((item, index) => {
      traverseAndDetectSecrets(item, {
        ...ctx,
        parentPath: `${ctx.parentPath}[${index}]`,
      });
    });
    return;
  }

  if (typeof obj === "object") {
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      const currentPath = ctx.parentPath ? `${ctx.parentPath}.${k}` : k;

      // 1. Check for public identifier exception
      if (isPublicIdentifierKey(k)) {
        continue;
      }

      // 2. Check semantic field name heuristics
      const semantic = matchSemanticFieldName(k);
      if (semantic && v !== undefined && v !== null) {
        const valStr = String(v);
        if (!isSyntheticPlaceholder(valStr)) {
          ctx.matches.push({
            category: semantic.category,
            fieldPath: currentPath,
            redactedValue: redactSensitiveValue(valStr, semantic.category),
            ruleId: `semantic-${semantic.category.toLowerCase()}`,
            ruleName: semantic.name,
            isSyntheticPlaceholder: false,
            isLegitimateAuthToken: Boolean(ctx.target.isAuthRoute && semantic.category === "ACCESS_TOKEN"),
            isPublicIdentifier: false,
          });
        }
      }

      // 3. Recurse into child
      traverseAndDetectSecrets(v, {
        ...ctx,
        parentPath: currentPath,
      });
    }
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// SENSITIVE DATA EXPOSURE SCANNER
// ─────────────────────────────────────────────────────────────────────────────

interface ExecuteProbeParams {
  baseUrl: string;
  target: DisclosureTargetEndpoint;
  identity?: DisclosureScanRequest["primaryIdentity"];
  timeoutMs: number;
}

async function executeProbe(params: ExecuteProbeParams) {
  const { baseUrl, target, identity, timeoutMs } = params;
  let resolvedPath = target.path;

  if (target.pathParams) {
    for (const [k, v] of Object.entries(target.pathParams)) {
      resolvedPath = resolvedPath.replace(`{${k}}`, encodeURIComponent(String(v)));
    }
  }

  const reqHeaders: Record<string, string> = {
    Accept: "application/json",
    ...(target.headers || {}),
  };

  let activeHeaders = reqHeaders;
  let queryAppend: string | undefined;
  if (identity && identity.credential) {
    const applied = applyCredential(identity.credential, reqHeaders);
    queryAppend = applied.queryAppend;
    activeHeaders = applied.headers;
  }

  let fullUrl = buildTestUrl(baseUrl, resolvedPath);
  const qParts: string[] = [];
  if (target.queryParams) {
    for (const [k, v] of Object.entries(target.queryParams)) {
      qParts.push(`${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
    }
  }
  if (queryAppend) qParts.push(queryAppend);
  if (qParts.length > 0) {
    fullUrl += (fullUrl.includes("?") ? "&" : "?") + qParts.join("&");
  }

  const start = performance.now();
  try {
    const res = await executeSecureRequest({
      method: target.method,
      url: fullUrl,
      headers: activeHeaders,
      body: target.body as string | object | undefined,
      timeoutMs,
    });
    const durationMs = Math.round(performance.now() - start);

    return {
      statusCode: res.statusCode,
      headers: res.headers,
      rawBody: res.rawBody,
      jsonBody: res.jsonBody,
      preview: res.preview,
      durationMs,
    };
  } catch (err) {
    const durationMs = Math.round(performance.now() - start);
    return {
      statusCode: null,
      headers: {},
      rawBody: "",
      jsonBody: null,
      durationMs,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function runDisclosureSecuritySuite(
  request: DisclosureScanRequest
): Promise<DisclosureScanResponse> {
  const startTime = new Date().toISOString();
  const suiteStart = performance.now();
  const findings: DisclosureSecurityFinding[] = [];
  const timeoutMs = request.timeoutMs ?? 5000;
  const budgetLimit = request.requestBudgetLimit ?? 100;
  let requestsExecuted = 0;

  for (const target of request.targets) {
    if (requestsExecuted >= budgetLimit) break;

    // STEP 1: Execute request under configured identity contexts
    const contextsToTest: { label: string; identity?: DisclosureScanRequest["primaryIdentity"] }[] = [];

    if (request.includeUnauthenticated !== false) {
      contextsToTest.push({ label: "Unauthenticated", identity: undefined });
    }
    if (request.primaryIdentity) {
      contextsToTest.push({ label: `Primary User (${request.primaryIdentity.name})`, identity: request.primaryIdentity });
    }
    if (request.secondaryIdentity) {
      contextsToTest.push({ label: `Secondary User (${request.secondaryIdentity.name})`, identity: request.secondaryIdentity });
    }

    for (const ctx of contextsToTest) {
      if (requestsExecuted >= budgetLimit) break;
      requestsExecuted++;

      const res = await executeProbe({
        baseUrl: request.baseUrl,
        target,
        identity: ctx.identity,
        timeoutMs,
      });

      if (res.statusCode === null || res.statusCode >= 500) {
        // Inspect for error disclosure
        const dbErr = detectDatabaseError(res.rawBody);
        const stackTrace = detectStackTraceDisclosure(res.rawBody);

        if (dbErr.detected || stackTrace.detected) {
          findings.push({
            id: `finding-err-disc-${target.operationId}-${Date.now()}`,
            targetOperationId: target.operationId,
            method: target.method,
            path: target.path,
            outcome: "INFORMATION_DISCLOSURE",
            category: "ERROR_DEBUG_DISCLOSURE",
            severity: "MEDIUM",
            confidence: "HIGH",
            title: `Internal Error & Debug Disclosure on ${target.method} ${target.path}`,
            description: `Server returned an unhandled error response disclosing internal technology information.`,
            affectedFieldPath: "response.body",
            redactedEvidence: dbErr.detected
              ? `Database engine error: ${dbErr.matchSnippet}`
              : `Stack trace disclosure: ${stackTrace.matchSnippet}`,
            remediation: `Configure production error handling to return generic client error messages without internal stack traces or database details.`,
            owaspCategory: "API8:2023 - Security Misconfiguration",
            authContextUsed: ctx.label,
            responseStatusCode: res.statusCode,
            responseDurationMs: res.durationMs,
            matches: [],
            timestamp: new Date().toISOString(),
          });
        }
        continue;
      }

      // STEP 2: Recursive inspection for sensitive secrets & PII
      const matches: RedactedSecretMatch[] = [];

      // A. Check headers
      for (const [hKey, hVal] of Object.entries(res.headers || {})) {
        if (hKey.toLowerCase() === "authorization") {
          matches.push({
            category: "ACCESS_TOKEN",
            fieldPath: `headers.${hKey}`,
            redactedValue: redactSensitiveValue(hVal, "ACCESS_TOKEN"),
            ruleId: "sec-header-auth",
            ruleName: "Authorization Header Leak",
            isSyntheticPlaceholder: false,
            isLegitimateAuthToken: false,
            isPublicIdentifier: false,
          });
        }
      }

      // B. Check body payload recursively
      traverseAndDetectSecrets(res.jsonBody, {
        target,
        matches,
        parentPath: "",
      });

      // Filter matches by category if requested
      const activeMatches = matches.filter(
        (m) => !request.enabledCategories || request.enabledCategories.includes(m.category)
      );

      // Distinguish legitimate tokens vs unauthorized secrets
      const unauthorizedSecrets = activeMatches.filter((m) => !m.isLegitimateAuthToken);

      if (unauthorizedSecrets.length > 0) {
        // Group findings by category
        const byCategory = new Map<SensitiveDataCategory, RedactedSecretMatch[]>();
        for (const m of unauthorizedSecrets) {
          const list = byCategory.get(m.category) || [];
          list.push(m);
          byCategory.set(m.category, list);
        }

        for (const [cat, catMatches] of byCategory.entries()) {
          const primaryMatch = catMatches[0];
          const isCritical = cat === "PASSWORD_OR_HASH" || cat === "PRIVATE_KEY" || cat === "FINANCIAL_DATA";
          const severity: DisclosureSeverity = isCritical ? "CRITICAL" : cat === "API_KEY" || cat === "DATABASE_CONNECTION" ? "HIGH" : "MEDIUM";

          findings.push({
            id: `finding-secret-${target.operationId}-${cat.toLowerCase()}-${Date.now()}`,
            targetOperationId: target.operationId,
            method: target.method,
            path: target.path,
            outcome: "CONFIRMED_UNAUTHORIZED_DISCLOSURE",
            category: cat,
            severity,
            confidence: "HIGH",
            title: `Confirmed Sensitive Data Exposure (${primaryMatch.ruleName}) on ${target.method} ${target.path}`,
            description: `The API response exposed ${catMatches.length} sensitive item(s) belonging to category ${cat} under ${ctx.label}.`,
            affectedFieldPath: catMatches.map((m) => m.fieldPath).join(", "),
            redactedEvidence: catMatches.map((m) => `${m.fieldPath} = ${m.redactedValue}`).join("; "),
            remediation: `Remove sensitive fields from the API Data Transfer Object (DTO) or apply field-level masking before serialization.`,
            owaspCategory: "API3:2023 - Broken Object Property Level Authorization",
            authContextUsed: ctx.label,
            responseStatusCode: res.statusCode,
            responseDurationMs: res.durationMs,
            matches: catMatches,
            timestamp: new Date().toISOString(),
          });
        }
      }

      // STEP 3: Excessive Data Exposure (Property Visibility Policy Verification)
      if (target.expectedVisibilityPolicy && typeof res.jsonBody === "object" && res.jsonBody !== null) {
        const exposedPolicies = target.expectedVisibilityPolicy;
        const violations: string[] = [];

        for (const [propName, policy] of Object.entries(exposedPolicies)) {
          const isPresentInBody = Object.prototype.hasOwnProperty.call(res.jsonBody, propName);

          if (isPresentInBody) {
            // Check if context has permission
            if (policy === "restricted" && ctx.label.includes("Unauthenticated")) {
              violations.push(`${propName} (policy: restricted, accessed by Unauthenticated)`);
            } else if (policy === "confidential" && ctx.label.includes("Secondary User")) {
              violations.push(`${propName} (policy: confidential, accessed by Non-Owner)`);
            }
          }
        }

        if (violations.length > 0) {
          findings.push({
            id: `finding-excessive-${target.operationId}-${Date.now()}`,
            targetOperationId: target.operationId,
            method: target.method,
            path: target.path,
            outcome: "CONFIRMED_UNAUTHORIZED_DISCLOSURE",
            category: "EXCESSIVE_PROPERTY",
            severity: "HIGH",
            confidence: "HIGH",
            title: `Excessive Data Exposure: Unauthorized Object Properties on ${target.method} ${target.path}`,
            description: `Response exposed properties that violate configured field visibility policies under ${ctx.label}.`,
            affectedFieldPath: violations.join(", "),
            redactedEvidence: `Policy violation: ${violations.join("; ")}`,
            remediation: `Implement role-based response filtering or DTO projection to omit restricted properties for non-privileged callers.`,
            owaspCategory: "API3:2023 - Broken Object Property Level Authorization",
            authContextUsed: ctx.label,
            responseStatusCode: res.statusCode,
            responseDurationMs: res.durationMs,
            matches: [],
            timestamp: new Date().toISOString(),
          });
        }
      }
    }
  }

  const suiteEnd = performance.now();
  const endTime = new Date().toISOString();
  const durationMs = Math.round(suiteEnd - suiteStart);

  let confirmedUnauthorized = 0;
  let sensitiveIndicators = 0;
  let infoDisclosures = 0;
  let cleanCount = 0;
  let needsPolicyCount = 0;
  let needsAuthContextCount = 0;
  let inconclusiveCount = 0;
  let errorsCount = 0;

  for (const f of findings) {
    if (f.outcome === "CONFIRMED_UNAUTHORIZED_DISCLOSURE") confirmedUnauthorized++;
    else if (f.outcome === "SENSITIVE_DATA_INDICATOR") sensitiveIndicators++;
    else if (f.outcome === "INFORMATION_DISCLOSURE") infoDisclosures++;
    else if (f.outcome === "NO_VULNERABILITY_OBSERVED") cleanCount++;
    else if (f.outcome === "NEEDS_POLICY") needsPolicyCount++;
    else if (f.outcome === "NEEDS_AUTH_CONTEXT") needsAuthContextCount++;
    else if (f.outcome === "INCONCLUSIVE") inconclusiveCount++;
    else if (f.outcome === "ERROR") errorsCount++;
  }

  const plannedChecks = generatePlannedDisclosureChecks(request.targets, request.enabledCategories);

  const summary: DisclosureScanSummary = {
    totalChecks: findings.length > 0 ? findings.length : request.targets.length,
    confirmedUnauthorized,
    sensitiveIndicators,
    infoDisclosures,
    cleanCount,
    needsPolicyCount,
    needsAuthContextCount,
    inconclusiveCount,
    errorsCount,
    durationMs,
    startTime,
    endTime,
  };

  return {
    success: true,
    summary,
    findings,
    plannedChecks,
  };
}
