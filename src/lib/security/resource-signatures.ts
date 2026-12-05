/**
 * API Forge — Unrestricted Resource Consumption Signatures & Analyzers (Phase 3F)
 *
 * Covers OWASP API Security Top 10 API4:2023 — Unrestricted Resource Consumption:
 * - Rate Limiting Analysis (RFC 6585, RFC 7231, RateLimit-*, X-RateLimit-*, Retry-After)
 * - Pagination & Response Size Controls (limit, pageSize, offset, negative/excessive boundaries)
 * - Request Payload Restrictions (maxLength, maxItems, maxProperties, schema boundary verification)
 * - Expensive Operation Analysis (search, reports, bulk, files, AI compute, approval gating)
 * - Timing & Observational Metrics (latency computation, status distribution)
 * - Generic Check Planner (100% pure, zero Node dependencies, safe for React UI imports)
 */

import type {
  ResourceCheckDomain,
  ResourceOutcome,
  ResourceSeverity,
  ResourceConfidence,
  RateLimitHeaders,
  PaginationParameterMeta,
  PaginationModel,
  PayloadConstraintMeta,
  ExpensiveOperationMeta,
  ResourceSecurityPolicy,
  PlannedResourceCheck,
  ResourceSanitizedEvidence,
  ResourceObservationalMetrics,
  ResourceSecurityFinding,
  ResourceTargetEndpoint,
  TargetOperationRef,
} from "./resource-types";

// ─────────────────────────────────────────────────────────────────────────────
// 1. RATE LIMIT HEADERS PARSER & ANALYZER
// ─────────────────────────────────────────────────────────────────────────────

export function parseRetryAfter(value: string | undefined): number | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  const numericSeconds = parseInt(trimmed, 10);
  if (!isNaN(numericSeconds) && numericSeconds >= 0) {
    return numericSeconds;
  }
  // Try parsing as HTTP Date string (e.g. "Wed, 21 Oct 2026 07:28:00 GMT")
  const parsedDate = Date.parse(trimmed);
  if (!isNaN(parsedDate)) {
    const diffSeconds = Math.max(0, Math.round((parsedDate - Date.now()) / 1000));
    return diffSeconds;
  }
  return undefined;
}

export function parseRateLimitHeaders(headers: Record<string, string>): RateLimitHeaders {
  const normalized: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    normalized[k.toLowerCase()] = v;
  }

  // Standard headers (IETF draft / RFC)
  const stdLimitStr = normalized["ratelimit-limit"];
  const stdRemStr = normalized["ratelimit-remaining"];
  const stdResetStr = normalized["ratelimit-reset"];
  const stdPolicy = normalized["ratelimit-policy"];

  // Legacy headers (X-RateLimit-*)
  const xLimitStr = normalized["x-ratelimit-limit"];
  const xRemStr = normalized["x-ratelimit-remaining"];
  const xResetStr = normalized["x-ratelimit-reset"];

  // Retry-After
  const retryAfterRaw = normalized["retry-after"];
  const retryAfter = parseRetryAfter(retryAfterRaw);

  const standardPresent = !!(stdLimitStr || stdRemStr || stdResetStr || stdPolicy);
  const legacyPresent = !!(xLimitStr || xRemStr || xResetStr);

  const limitVal = stdLimitStr ? parseInt(stdLimitStr, 10) : xLimitStr ? parseInt(xLimitStr, 10) : undefined;
  const remVal = stdRemStr ? parseInt(stdRemStr, 10) : xRemStr ? parseInt(xRemStr, 10) : undefined;
  const resetVal = stdResetStr ? parseInt(stdResetStr, 10) : xResetStr ? parseInt(xResetStr, 10) : undefined;

  return {
    limit: !isNaN(limitVal as number) ? limitVal : undefined,
    remaining: !isNaN(remVal as number) ? remVal : undefined,
    reset: !isNaN(resetVal as number) ? resetVal : undefined,
    retryAfter,
    retryAfterRaw,
    policy: stdPolicy,
    standardHeadersPresent: standardPresent,
    legacyHeadersPresent: legacyPresent,
    allRawHeaders: normalized,
  };
}

export function analyzeRateLimitResponse(
  operation: TargetOperationRef,
  checkId: string,
  statusCode: number,
  headers: Record<string, string>,
  policy?: ResourceSecurityPolicy,
  sampleRequestsSent: number = 1
): ResourceSecurityFinding[] {
  const findings: ResourceSecurityFinding[] = [];
  const rateLimitMeta = parseRateLimitHeaders(headers);

  // 1. Handling HTTP 429 Too Many Requests
  if (statusCode === 429) {
    if (rateLimitMeta.retryAfter !== undefined) {
      findings.push({
        id: `finding-${checkId}-rate-limit-enforced`,
        checkId,
        securityDomain: "RATE_LIMITING",
        outcome: "NO_VULNERABILITY_OBSERVED",
        severity: "INFO",
        confidence: "CONFIRMED",
        title: "Rate Limiting Properly Enforced with Retry-After",
        description: `Operation ${operation.method} ${operation.path} returned HTTP 429 with standard Retry-After header (${rateLimitMeta.retryAfter}s). Resource consumption is properly controlled.`,
        affectedOperation: operation,
        affectedParameterOrHeader: "Retry-After",
        evidence: {
          responseStatus: statusCode,
          responseHeaders: sanitizeHeaders(headers),
          rateLimitHeaders: rateLimitMeta,
          evidenceNotes: [`HTTP 429 received with Retry-After: ${rateLimitMeta.retryAfterRaw}`],
        },
        remediation: "No remediation required. Rate limiting controls and retry signaling are properly implemented.",
        owaspCategory: "API4:2023 Unrestricted Resource Consumption",
        cweId: "CWE-770",
      });
    } else {
      findings.push({
        id: `finding-${checkId}-rate-limit-missing-retry-after`,
        checkId,
        securityDomain: "RATE_LIMITING",
        outcome: "SECURITY_RECOMMENDATION",
        severity: "LOW",
        confidence: "HIGH",
        title: "HTTP 429 Missing Retry-After Header",
        description: `Operation ${operation.method} ${operation.path} returned HTTP 429 Too Many Requests, but did not provide a Retry-After header to indicate when the client may retry safely.`,
        affectedOperation: operation,
        affectedParameterOrHeader: "Retry-After",
        evidence: {
          responseStatus: statusCode,
          responseHeaders: sanitizeHeaders(headers),
          rateLimitHeaders: rateLimitMeta,
          evidenceNotes: ["HTTP 429 received without standard Retry-After header."],
        },
        remediation: "Add a standard Retry-After header (in seconds or HTTP-date) to HTTP 429 responses to prevent immediate client retry loops.",
        owaspCategory: "API4:2023 Unrestricted Resource Consumption",
        cweId: "CWE-770",
      });
    }
    return findings;
  }

  // 2. Explicit Quota Policy Violation Evaluation
  if (policy?.documentedQuotaPerMinute && sampleRequestsSent > policy.documentedQuotaPerMinute) {
    findings.push({
      id: `finding-${checkId}-quota-violation`,
      checkId,
      securityDomain: "RATE_LIMITING",
      outcome: "CONFIRMED_VULNERABILITY",
      severity: "HIGH",
      confidence: "CONFIRMED",
      title: "Documented Rate Limit Quota Exceeded Without Enforcement",
      description: `Operation ${operation.method} ${operation.path} documented a quota of ${policy.documentedQuotaPerMinute} requests/min, but accepted ${sampleRequestsSent} requests within the window without returning HTTP 429 or decrementing remaining quota.`,
      affectedOperation: operation,
      evidence: {
        responseStatus: statusCode,
        responseHeaders: sanitizeHeaders(headers),
        rateLimitHeaders: rateLimitMeta,
        evidenceNotes: [
          `Documented quota: ${policy.documentedQuotaPerMinute} req/min`,
          `Sample requests dispatched: ${sampleRequestsSent}`,
          `Response status received: ${statusCode}`,
        ],
      },
      remediation: "Enforce the documented rate limit quota using an API gateway, token bucket, or middleware layer returning HTTP 429 upon threshold breach.",
      owaspCategory: "API4:2023 Unrestricted Resource Consumption",
      cweId: "CWE-770",
    });
    return findings;
  }

  // 3. Header Presence & Visibility Evaluation
  if (rateLimitMeta.standardHeadersPresent) {
    // Check internal consistency
    if (
      rateLimitMeta.limit !== undefined &&
      rateLimitMeta.remaining !== undefined &&
      rateLimitMeta.remaining > rateLimitMeta.limit
    ) {
      findings.push({
        id: `finding-${checkId}-inconsistent-headers`,
        checkId,
        securityDomain: "RATE_LIMITING",
        outcome: "SUSPICIOUS_INDICATOR",
        severity: "LOW",
        confidence: "MEDIUM",
        title: "Inconsistent RateLimit Headers Detected",
        description: `RateLimit-Remaining (${rateLimitMeta.remaining}) is greater than RateLimit-Limit (${rateLimitMeta.limit}) on ${operation.method} ${operation.path}.`,
        affectedOperation: operation,
        affectedParameterOrHeader: "RateLimit-Remaining",
        evidence: {
          responseStatus: statusCode,
          responseHeaders: sanitizeHeaders(headers),
          rateLimitHeaders: rateLimitMeta,
        },
        remediation: "Ensure rate limit tracking counters accurately reflect configured limits.",
        owaspCategory: "API4:2023 Unrestricted Resource Consumption",
        cweId: "CWE-770",
      });
    } else {
      findings.push({
        id: `finding-${checkId}-ratelimit-headers-active`,
        checkId,
        securityDomain: "RATE_LIMITING",
        outcome: "NO_VULNERABILITY_OBSERVED",
        severity: "INFO",
        confidence: "CONFIRMED",
        title: "Standard RateLimit Headers Present",
        description: `Operation ${operation.method} ${operation.path} publishes standard RateLimit headers (Limit: ${rateLimitMeta.limit ?? "N/A"}, Remaining: ${rateLimitMeta.remaining ?? "N/A"}).`,
        affectedOperation: operation,
        affectedParameterOrHeader: "RateLimit-Limit",
        evidence: {
          responseStatus: statusCode,
          responseHeaders: sanitizeHeaders(headers),
          rateLimitHeaders: rateLimitMeta,
        },
        remediation: "Maintain consistent rate limit header publishing across all endpoints.",
        owaspCategory: "API4:2023 Unrestricted Resource Consumption",
        cweId: "CWE-770",
      });
    }
  } else if (rateLimitMeta.legacyHeadersPresent) {
    findings.push({
      id: `finding-${checkId}-legacy-ratelimit-headers`,
      checkId,
      securityDomain: "RATE_LIMITING",
      outcome: "SECURITY_RECOMMENDATION",
      severity: "LOW",
      confidence: "HIGH",
      title: "Legacy X-RateLimit Headers in Use",
      description: `Operation ${operation.method} ${operation.path} provides legacy X-RateLimit-* headers instead of the standardized IETF RateLimit-* headers.`,
      affectedOperation: operation,
      affectedParameterOrHeader: "X-RateLimit-*",
      evidence: {
        responseStatus: statusCode,
        responseHeaders: sanitizeHeaders(headers),
        rateLimitHeaders: rateLimitMeta,
      },
      remediation: "Upgrade to standard IETF RateLimit-* headers (RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset) for modern client interoperability.",
      owaspCategory: "API4:2023 Unrestricted Resource Consumption",
      cweId: "CWE-770",
    });
  } else {
    // FALSE-POSITIVE PREVENTION: Absence of headers in small sample is NOT a confirmed vulnerability
    findings.push({
      id: `finding-${checkId}-no-headers-inconclusive`,
      checkId,
      securityDomain: "RATE_LIMITING",
      outcome: "INCONCLUSIVE",
      severity: "INFO",
      confidence: "LOW",
      title: "Rate Limiting Not Triggered in Sample Probing",
      description: `A bounded sample of ${sampleRequestsSent} requests did not trigger HTTP 429 or return explicit RateLimit headers for ${operation.method} ${operation.path}. In the absence of a documented quota policy, this cannot be classified as a vulnerability without stress testing (which is intentionally disallowed).`,
      affectedOperation: operation,
      evidence: {
        responseStatus: statusCode,
        responseHeaders: sanitizeHeaders(headers),
        rateLimitHeaders: rateLimitMeta,
        evidenceNotes: [
          "Absence of rate limit headers does not prove rate limiting is missing.",
          "Stress testing or DoS probing is strictly prohibited.",
        ],
      },
      remediation: "Consider exposing standard RateLimit-* response headers and defining explicit rate limit quotas in your API documentation.",
      owaspCategory: "API4:2023 Unrestricted Resource Consumption",
      cweId: "CWE-770",
    });
  }

  return findings;
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. PAGINATION & RESPONSE SIZE ANALYZER
// ─────────────────────────────────────────────────────────────────────────────

const PAGINATION_PARAM_NAMES = [
  "limit",
  "pagesize",
  "page_size",
  "per_page",
  "perpage",
  "size",
  "count",
  "max",
  "page",
  "offset",
  "cursor",
  "starting_after",
  "ending_before",
  "next_token",
  "token",
];

export function detectPaginationParameters(
  queryParams?: Record<string, string>,
  schemaProps?: Record<string, any>
): PaginationParameterMeta[] {
  const detected: PaginationParameterMeta[] = [];
  const foundNames = new Set<string>();

  // 1. Inspect query parameters
  if (queryParams) {
    for (const [name, val] of Object.entries(queryParams)) {
      const lower = name.toLowerCase();
      if (PAGINATION_PARAM_NAMES.includes(lower) && !foundNames.has(lower)) {
        foundNames.add(lower);
        detected.push({
          name,
          in: "query",
          type: "integer",
          model: inferPaginationModel(lower),
          declaredDefault: parseInt(val, 10) || undefined,
        });
      }
    }
  }

  // 2. Inspect OpenAPI schema properties
  if (schemaProps) {
    for (const [name, prop] of Object.entries(schemaProps)) {
      const lower = name.toLowerCase();
      if (PAGINATION_PARAM_NAMES.includes(lower)) {
        const existing = detected.find((d) => d.name.toLowerCase() === lower);
        if (existing) {
          if ((prop as any)?.maximum !== undefined) existing.declaredMax = (prop as any).maximum;
          if ((prop as any)?.default !== undefined) existing.declaredDefault = (prop as any).default;
          if ((prop as any)?.minimum !== undefined) existing.minimum = (prop as any).minimum;
          if ((prop as any)?.type) existing.type = (prop as any).type;
        } else {
          foundNames.add(lower);
          detected.push({
            name,
            in: "query",
            type: (prop as any)?.type ?? "integer",
            model: inferPaginationModel(lower),
            declaredMax: (prop as any)?.maximum,
            declaredDefault: (prop as any)?.default,
            minimum: (prop as any)?.minimum,
          });
        }
      }
    }
  }

  return detected;
}

function inferPaginationModel(paramName: string): PaginationModel {
  if (["limit", "pagesize", "page_size", "per_page", "perpage", "size", "count", "max"].includes(paramName)) {
    return "page-size";
  }
  if (["offset"].includes(paramName)) {
    return "offset-limit";
  }
  if (["page"].includes(paramName)) {
    return "page-number";
  }
  if (["cursor", "starting_after", "ending_before", "next_token", "token"].includes(paramName)) {
    return "cursor";
  }
  return "unknown";
}

export function analyzePaginationBoundaries(
  operation: TargetOperationRef,
  checkId: string,
  probeType: "NEGATIVE_VALUE" | "EXCESSIVE_VALUE" | "SCHEMA_MAX_UNDEFINED",
  paramName: string,
  statusCode: number,
  responseBodySnippet: string,
  headers: Record<string, string>,
  declaredMax?: number
): ResourceSecurityFinding[] {
  const findings: ResourceSecurityFinding[] = [];

  if (probeType === "SCHEMA_MAX_UNDEFINED") {
    findings.push({
      id: `finding-${checkId}-unbounded-page-size-schema`,
      checkId,
      securityDomain: "PAGINATION_CONTROLS",
      outcome: "SECURITY_RECOMMENDATION",
      severity: "LOW",
      confidence: "HIGH",
      title: "Unbounded Pagination Limit Parameter in Schema",
      description: `Pagination parameter '${paramName}' on ${operation.method} ${operation.path} has no documented 'maximum' constraint in its schema, leaving allowable client page size unspecified.`,
      affectedOperation: operation,
      affectedParameterOrHeader: paramName,
      evidence: {
        evidenceNotes: [`Parameter '${paramName}' missing schema maximum limit constraint.`],
      },
      remediation: `Define an explicit 'maximum' constraint (e.g. maximum: 100) on parameter '${paramName}' and enforce server-side clamping.`,
      owaspCategory: "API4:2023 Unrestricted Resource Consumption",
      cweId: "CWE-770",
    });
    return findings;
  }

  if (probeType === "NEGATIVE_VALUE") {
    // Sending e.g. limit=-1 or offset=-1
    if (statusCode >= 500) {
      findings.push({
        id: `finding-${checkId}-negative-pagination-500`,
        checkId,
        securityDomain: "PAGINATION_CONTROLS",
        outcome: "CONFIRMED_VULNERABILITY",
        severity: "HIGH",
        confidence: "CONFIRMED",
        title: "Server Error on Negative Pagination Parameter",
        description: `Passing a negative value (${paramName}=-1) to ${operation.method} ${operation.path} caused an unhandled internal server error (HTTP ${statusCode}).`,
        affectedOperation: operation,
        affectedParameterOrHeader: paramName,
        evidence: {
          requestUrl: `${operation.path}?${paramName}=-1`,
          responseStatus: statusCode,
          responseSnippet: responseBodySnippet.slice(0, 300),
          evidenceNotes: ["Negative pagination input provoked an unhandled server error (possible SQL OFFSET/LIMIT syntax error or unhandled exception)."],
        },
        remediation: `Validate that '${paramName}' is a positive integer (minimum: 1 or 0) and reject negative values with HTTP 400 Bad Request.`,
        owaspCategory: "API4:2023 Unrestricted Resource Consumption",
        cweId: "CWE-770",
      });
    } else if (statusCode >= 400 && statusCode < 500) {
      findings.push({
        id: `finding-${checkId}-negative-pagination-rejected`,
        checkId,
        securityDomain: "PAGINATION_CONTROLS",
        outcome: "NO_VULNERABILITY_OBSERVED",
        severity: "INFO",
        confidence: "CONFIRMED",
        title: "Negative Pagination Parameter Properly Rejected",
        description: `Operation ${operation.method} ${operation.path} correctly rejected negative pagination parameter ${paramName}=-1 with HTTP ${statusCode}.`,
        affectedOperation: operation,
        affectedParameterOrHeader: paramName,
        evidence: {
          requestUrl: `${operation.path}?${paramName}=-1`,
          responseStatus: statusCode,
        },
        remediation: "Continue enforcing input validation on pagination parameters.",
        owaspCategory: "API4:2023 Unrestricted Resource Consumption",
        cweId: "CWE-770",
      });
    } else if (statusCode === 200) {
      // Check if server treated -1 as infinite dump or clamped to default
      findings.push({
        id: `finding-${checkId}-negative-pagination-accepted`,
        checkId,
        securityDomain: "PAGINATION_CONTROLS",
        outcome: "SUSPICIOUS_INDICATOR",
        severity: "MEDIUM",
        confidence: "MEDIUM",
        title: "Negative Pagination Parameter Silently Accepted",
        description: `Passing ${paramName}=-1 to ${operation.method} ${operation.path} returned HTTP 200 OK without input validation rejection. Verify that this does not bypass limit capping.`,
        affectedOperation: operation,
        affectedParameterOrHeader: paramName,
        evidence: {
          requestUrl: `${operation.path}?${paramName}=-1`,
          responseStatus: statusCode,
          responseSnippet: responseBodySnippet.slice(0, 300),
        },
        remediation: `Explicitly validate '${paramName}' to ensure it is >= 1 (or 0 for offset), returning HTTP 400 when invalid.`,
        owaspCategory: "API4:2023 Unrestricted Resource Consumption",
        cweId: "CWE-770",
      });
    }
  }

  if (probeType === "EXCESSIVE_VALUE") {
    // Sending e.g. limit=10000
    if (statusCode >= 400 && statusCode < 500) {
      findings.push({
        id: `finding-${checkId}-excessive-pagination-rejected`,
        checkId,
        securityDomain: "PAGINATION_CONTROLS",
        outcome: "NO_VULNERABILITY_OBSERVED",
        severity: "INFO",
        confidence: "CONFIRMED",
        title: "Excessive Pagination Value Rejected",
        description: `Operation ${operation.method} ${operation.path} rejected an out-of-bounds pagination request with HTTP ${statusCode}.`,
        affectedOperation: operation,
        affectedParameterOrHeader: paramName,
        evidence: {
          responseStatus: statusCode,
        },
        remediation: "Input boundary enforcement is functioning properly.",
        owaspCategory: "API4:2023 Unrestricted Resource Consumption",
        cweId: "CWE-770",
      });
    } else if (statusCode === 200) {
      // Try to determine item count in response JSON if possible
      let returnedCount: number | undefined;
      try {
        const parsed = JSON.parse(responseBodySnippet);
        if (Array.isArray(parsed)) {
          returnedCount = parsed.length;
        } else if (parsed && typeof parsed === "object") {
          for (const key of ["items", "data", "results", "records"]) {
            if (Array.isArray(parsed[key])) {
              returnedCount = parsed[key].length;
              break;
            }
          }
        }
      } catch {
        // Snippet not JSON or incomplete
      }

      const maxLimit = declaredMax ?? 100;
      if (returnedCount !== undefined && returnedCount > maxLimit) {
        findings.push({
          id: `finding-${checkId}-excessive-pagination-unclamped`,
          checkId,
          securityDomain: "PAGINATION_CONTROLS",
          outcome: "CONFIRMED_VULNERABILITY",
          severity: "HIGH",
          confidence: "CONFIRMED",
          title: "Excessive Page Size Permitted Without Clamping",
          description: `Operation ${operation.method} ${operation.path} returned ${returnedCount} items when queried with an excessive limit, violating the maximum safe boundary of ${maxLimit}.`,
          affectedOperation: operation,
          affectedParameterOrHeader: paramName,
          evidence: {
            responseStatus: statusCode,
            evidenceNotes: [
              `Max allowable limit: ${maxLimit}`,
              `Returned record count: ${returnedCount}`,
            ],
          },
          remediation: `Enforce a strict server-side maximum on '${paramName}' (e.g. clamp to Math.min(requested, ${maxLimit})).`,
          owaspCategory: "API4:2023 Unrestricted Resource Consumption",
          cweId: "CWE-770",
        });
      } else {
        findings.push({
          id: `finding-${checkId}-pagination-clamped`,
          checkId,
          securityDomain: "PAGINATION_CONTROLS",
          outcome: "NO_VULNERABILITY_OBSERVED",
          severity: "INFO",
          confidence: "HIGH",
          title: "Page Size Clamped to Safe Maximum",
          description: `Operation ${operation.method} ${operation.path} successfully clamped or bounded the response size when queried with an excessive pagination parameter.`,
          affectedOperation: operation,
          affectedParameterOrHeader: paramName,
          evidence: {
            responseStatus: statusCode,
            evidenceNotes: [`Items returned (${returnedCount ?? "bounded"}) remained within safe boundaries.`],
          },
          remediation: "Maintain server-side boundary clamping.",
          owaspCategory: "API4:2023 Unrestricted Resource Consumption",
          cweId: "CWE-770",
        });
      }
    }
  }

  return findings;
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. REQUEST PAYLOAD RESTRICTIONS ANALYZER
// ─────────────────────────────────────────────────────────────────────────────

export function extractPayloadConstraints(schema?: Record<string, any>): PayloadConstraintMeta[] {
  const constraints: PayloadConstraintMeta[] = [];
  if (!schema || typeof schema !== "object") return constraints;

  const props = schema.properties || {};
  for (const [propName, propDef] of Object.entries(props)) {
    if (!propDef || typeof propDef !== "object") continue;
    const def = propDef as Record<string, any>;

    if (typeof def.maxLength === "number") {
      constraints.push({ property: propName, constraintType: "maxLength", declaredLimit: def.maxLength });
    }
    if (typeof def.maxItems === "number") {
      constraints.push({ property: propName, constraintType: "maxItems", declaredLimit: def.maxItems });
    }
    if (typeof def.maxProperties === "number") {
      constraints.push({ property: propName, constraintType: "maxProperties", declaredLimit: def.maxProperties });
    }
    if (typeof def.maximum === "number") {
      constraints.push({ property: propName, constraintType: "maximum", declaredLimit: def.maximum });
    }
  }

  return constraints;
}

export function analyzePayloadBoundaryResponse(
  operation: TargetOperationRef,
  checkId: string,
  constraint: PayloadConstraintMeta,
  statusCode: number,
  responseSnippet: string
): ResourceSecurityFinding[] {
  const findings: ResourceSecurityFinding[] = [];

  // When a bounded probe exceeding the limit by 1 is sent:
  if (statusCode >= 400 && statusCode < 500) {
    // Correctly rejected
    findings.push({
      id: `finding-${checkId}-${constraint.property}-boundary-enforced`,
      checkId,
      securityDomain: "PAYLOAD_RESTRICTIONS",
      outcome: "NO_VULNERABILITY_OBSERVED",
      severity: "INFO",
      confidence: "CONFIRMED",
      title: `Payload Boundary Enforced for '${constraint.property}'`,
      description: `Operation ${operation.method} ${operation.path} rejected payload exceeding ${constraint.constraintType}=${constraint.declaredLimit} with HTTP ${statusCode}.`,
      affectedOperation: operation,
      affectedParameterOrHeader: constraint.property,
      evidence: {
        responseStatus: statusCode,
        evidenceNotes: [`Boundary ${constraint.constraintType} (${constraint.declaredLimit}) was strictly enforced by server.`],
      },
      remediation: "Continue enforcing schema constraints.",
      owaspCategory: "API4:2023 Unrestricted Resource Consumption",
      cweId: "CWE-770",
    });
  } else if (statusCode === 200 || statusCode === 201 || statusCode === 204) {
    // Accepted despite exceeding documented boundary
    findings.push({
      id: `finding-${checkId}-${constraint.property}-boundary-violated`,
      checkId,
      securityDomain: "PAYLOAD_RESTRICTIONS",
      outcome: "CONFIRMED_VULNERABILITY",
      severity: "HIGH",
      confidence: "CONFIRMED",
      title: `Documented Boundary Not Enforced for '${constraint.property}'`,
      description: `Operation ${operation.method} ${operation.path} accepted a request exceeding documented ${constraint.constraintType}=${constraint.declaredLimit} without returning HTTP 400/422.`,
      affectedOperation: operation,
      affectedParameterOrHeader: constraint.property,
      evidence: {
        responseStatus: statusCode,
        responseSnippet: responseSnippet.slice(0, 300),
        evidenceNotes: [`Payload violated ${constraint.constraintType} limit of ${constraint.declaredLimit} but was accepted with HTTP ${statusCode}.`],
      },
      remediation: `Validate payload schemas on the server using an OpenAPI-compliant validator and reject payloads exceeding '${constraint.constraintType}'.`,
      owaspCategory: "API4:2023 Unrestricted Resource Consumption",
      cweId: "CWE-770",
    });
  } else if (statusCode >= 500) {
    findings.push({
      id: `finding-${checkId}-${constraint.property}-boundary-error`,
      checkId,
      securityDomain: "PAYLOAD_RESTRICTIONS",
      outcome: "SUSPICIOUS_INDICATOR",
      severity: "MEDIUM",
      confidence: "HIGH",
      title: `Server Error on Payload Boundary Probe for '${constraint.property}'`,
      description: `Operation ${operation.method} ${operation.path} raised an unhandled internal server error (HTTP ${statusCode}) when testing boundary values for '${constraint.property}'.`,
      affectedOperation: operation,
      affectedParameterOrHeader: constraint.property,
      evidence: {
        responseStatus: statusCode,
        responseSnippet: responseSnippet.slice(0, 300),
      },
      remediation: "Handle schema validation errors gracefully at the input parsing layer.",
      owaspCategory: "API4:2023 Unrestricted Resource Consumption",
      cweId: "CWE-770",
    });
  }

  return findings;
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. EXPENSIVE OPERATION ANALYZER
// ─────────────────────────────────────────────────────────────────────────────

const EXPENSIVE_PATTERNS: Array<{ regex: RegExp; category: ExpensiveOperationMeta["category"]; reason: string }> = [
  { regex: /\b(search|query|find|filter)\b/i, category: "search", reason: "Free-text search or multi-parameter query endpoint" },
  { regex: /\b(report|reports|export|dump|analytics|metrics|download)\b/i, category: "export_report", reason: "Large reporting, analytics, or data export operation" },
  { regex: /\b(bulk|batch|import|sync|multi)\b/i, category: "bulk_batch", reason: "Bulk or batch execution endpoint" },
  { regex: /\b(upload|convert|transform|render|process)\b/i, category: "file_processing", reason: "File upload or heavy media/document conversion" },
  { regex: /\b(ai|ml|generate|predict|inference|classify|train)\b/i, category: "ai_compute", reason: "AI, machine learning, or CPU/GPU-intensive compute operation" },
];

export function classifyExpensiveOperation(
  path: string,
  method: string,
  summary?: string,
  description?: string
): ExpensiveOperationMeta {
  const text = `${path} ${method} ${summary || ""} ${description || ""}`;
  for (const { regex, category, reason } of EXPENSIVE_PATTERNS) {
    if (regex.test(text)) {
      return {
        isExpensive: true,
        category,
        detectionReason: reason,
      };
    }
  }
  return { isExpensive: false };
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. TIMING & OBSERVATIONAL METRICS CALCULATOR
// ─────────────────────────────────────────────────────────────────────────────

export function calculateObservationalMetrics(
  durations: number[],
  statusCodes: number[],
  skippedCount: number = 0,
  rateLimitEncountered: boolean = false,
  stopReason?: string,
  interrupted: boolean = false
): ResourceObservationalMetrics {
  const requestsExecuted = durations.length;
  const statusDistribution: Record<number, number> = {};
  for (const sc of statusCodes) {
    statusDistribution[sc] = (statusDistribution[sc] || 0) + 1;
  }

  if (durations.length === 0) {
    return {
      requestsExecuted: 0,
      requestsSkipped: skippedCount,
      durationsMs: [],
      minLatencyMs: 0,
      maxLatencyMs: 0,
      medianLatencyMs: 0,
      statusDistribution,
      rateLimitEncountered,
      stopReason,
      interrupted,
    };
  }

  const sorted = [...durations].sort((a, b) => a - b);
  const minLatencyMs = sorted[0];
  const maxLatencyMs = sorted[sorted.length - 1];
  const mid = Math.floor(sorted.length / 2);
  const medianLatencyMs = sorted.length % 2 === 0 ? Math.round((sorted[mid - 1] + sorted[mid]) / 2) : sorted[mid];

  return {
    requestsExecuted,
    requestsSkipped: skippedCount,
    durationsMs: durations,
    minLatencyMs,
    maxLatencyMs,
    medianLatencyMs,
    statusDistribution,
    rateLimitEncountered,
    stopReason,
    interrupted,
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. SANITIZATION & REDACTION HELPERS
// ─────────────────────────────────────────────────────────────────────────────

const SENSITIVE_HEADERS = ["authorization", "cookie", "set-cookie", "x-api-key", "api-key"];

export function sanitizeHeaders(headers: Record<string, string>): Record<string, string> {
  const sanitized: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (SENSITIVE_HEADERS.includes(k.toLowerCase())) {
      sanitized[k] = "[REDACTED]";
    } else {
      sanitized[k] = v;
    }
  }
  return sanitized;
}

// ─────────────────────────────────────────────────────────────────────────────
// 7. GENERIC CHECK PLANNER (100% PURE, SAFE FOR REACT UI)
// ─────────────────────────────────────────────────────────────────────────────

export function generatePlannedResourceChecks(
  endpoints: ResourceTargetEndpoint[],
  policy?: ResourceSecurityPolicy
): PlannedResourceCheck[] {
  const checks: PlannedResourceCheck[] = [];

  for (const ep of endpoints) {
    const opRef: TargetOperationRef = {
      operationId: ep.operationId,
      method: ep.method,
      path: ep.path,
    };

    // 1. Rate Limiting Check
    const rateLimitNeedsPolicy = !policy?.documentedQuotaPerMinute;
    checks.push({
      id: `check-${ep.operationId}-rate-limiting`,
      securityDomain: "RATE_LIMITING",
      targetOperation: opRef,
      generationReason: "Verify RateLimit headers, Retry-After signaling, and quota compliance under controlled sampling.",
      readinessStatus: rateLimitNeedsPolicy ? "NEEDS_POLICY" : "READY",
      requiredPolicy: rateLimitNeedsPolicy ? ["documentedQuotaPerMinute"] : undefined,
      requiresApproval: false,
      estimatedRequests: 3,
      expectedBehavior: "API returns standard RateLimit headers or HTTP 429 with Retry-After when quotas are reached.",
      safeguards: [
        "Bounded sample of 3 requests",
        "Immediate halt on HTTP 429 or 503",
        "Respect Retry-After",
        "Strictly non-DoS",
      ],
    });

    // 2. Pagination Controls Check
    const paginationParams = ep.paginationParams || detectPaginationParameters(ep.queryParams, ep.requestSchema?.properties as Record<string, any> | undefined);
    if (paginationParams.length > 0) {
      for (const p of paginationParams) {
        checks.push({
          id: `check-${ep.operationId}-pagination-${p.name}`,
          securityDomain: "PAGINATION_CONTROLS",
          targetOperation: opRef,
          generationReason: `Evaluate pagination parameter '${p.name}' for boundary clamping, negative values, and declared max constraints.`,
          readinessStatus: "READY",
          requiresApproval: false,
          estimatedRequests: 2,
          expectedBehavior: `Parameter '${p.name}' enforces lower bound (rejects negative) and upper bound clamping.`,
          safeguards: [
            "Bounded probes (-1, declaredMax + 1)",
            "No unbounded result queries",
            "Clamping verification without large allocations",
          ],
        });
      }
    }

    // 3. Request Payload Restrictions Check
    const constraints = ep.payloadConstraints || extractPayloadConstraints(ep.requestSchema);
    if (constraints.length > 0 && ["POST", "PUT", "PATCH"].includes(ep.method)) {
      for (const c of constraints) {
        checks.push({
          id: `check-${ep.operationId}-payload-${c.property}`,
          securityDomain: "PAYLOAD_RESTRICTIONS",
          targetOperation: opRef,
          generationReason: `Validate documented schema restriction ${c.constraintType}=${c.declaredLimit} on property '${c.property}'.`,
          readinessStatus: "READY",
          requiresApproval: false,
          estimatedRequests: 1,
          expectedBehavior: `Server rejects payloads exceeding ${c.constraintType} with HTTP 400 or 422.`,
          safeguards: [
            `Single safe probe of size limit + 1`,
            "No decompression bombs, deep recursion, or large files",
          ],
        });
      }
    }

    // 4. Expensive Operation Check
    const expensiveMeta = ep.expensiveMeta || classifyExpensiveOperation(ep.path, ep.method, ep.summary, ep.description);
    if (expensiveMeta.isExpensive) {
      const isApproved = !!policy?.allowExpensiveProbing;
      checks.push({
        id: `check-${ep.operationId}-expensive-${expensiveMeta.category}`,
        securityDomain: "EXPENSIVE_OPERATIONS",
        targetOperation: opRef,
        generationReason: `Operation classified as expensive (${expensiveMeta.category}: ${expensiveMeta.detectionReason}). Requires explicit approval before probe.`,
        readinessStatus: isApproved ? "READY" : "NEEDS_APPROVAL",
        requiresApproval: true,
        estimatedRequests: 1,
        expectedBehavior: "Expensive operation must require authentication, enforce strict rate limiting, or be gated by approval.",
        safeguards: [
          "Explicit user approval required before execution",
          "Single probe only",
          "Immediate latency threshold abort",
        ],
      });
    }
  }

  return checks;
}
