/**
 * API Forge — Unrestricted Resource Consumption Scanner Engine (Phase 3F)
 *
 * Implements automated, evidence-based evaluation of OWASP API4:2023:
 * - Rate Limiting Analysis (HTTP 429, Retry-After, RateLimit-*, X-RateLimit-*, quota verification)
 * - Pagination & Response Size Controls (limit, pageSize, offset, negative/excessive boundaries)
 * - Request Payload Restrictions (maxLength, maxItems, maxProperties, schema boundary verification)
 * - Expensive Operation Analysis (search, export, bulk, AI, approval gating)
 * - Observational Timing Metrics (min, max, median latency, status distribution)
 *
 * Strict Non-Destructive Safeguards:
 * - Request budget: default 10 requests, maximum 30 requests
 * - Concurrency: default 1, maximum 2
 * - Immediate abort on HTTP 429, HTTP 503, consecutive 5xx errors, or latency threshold breach
 * - Strictly respects Retry-After
 * - Absolute prohibition against DoS, stress testing, or resource exhaustion
 */

import { executeSecureRequest } from "../tester/transport";
import type { TransportOptions, TransportResponse } from "../tester/transport";
import type {
  ResourceScanRequest,
  ResourceScanResponse,
  ResourceScanSummary,
  ResourceSecurityFinding,
  PlannedResourceCheck,
  ResourceTargetEndpoint,
  TargetOperationRef,
  ResourceSecurityPolicy,
  PayloadConstraintMeta,
} from "./resource-types";
import {
  generatePlannedResourceChecks,
  parseRateLimitHeaders,
  analyzeRateLimitResponse,
  detectPaginationParameters,
  analyzePaginationBoundaries,
  extractPayloadConstraints,
  analyzePayloadBoundaryResponse,
  classifyExpensiveOperation,
  calculateObservationalMetrics,
  sanitizeHeaders,
} from "./resource-signatures";

export { generatePlannedResourceChecks } from "./resource-signatures";

// In-memory set for cancellation tokens
const activeCancellations = new Set<string>();

export function cancelResourceScan(token: string): boolean {
  if (token) {
    activeCancellations.add(token);
    return true;
  }
  return false;
}

export function isScanCancelled(token?: string): boolean {
  return Boolean(token && activeCancellations.has(token));
}

export function cleanupCancellation(token?: string): void {
  if (token) {
    activeCancellations.delete(token);
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function runResourceConsumptionScan(
  request: ResourceScanRequest
): Promise<ResourceScanResponse> {
  const startTime = Date.now();
  const { baseUrl, endpoints, policy = {}, selectedCheckIds, cancellationToken } = request;

  // Enforce server-side safeguard constraints
  const requestBudgetLimit = Math.min(30, Math.max(1, policy.requestBudget ?? 10));
  const latencyThresholdMs = policy.latencyThresholdMs ?? 5000;
  const allowExpensive = Boolean(policy.allowExpensiveProbing);
  const allowRepeated = Boolean(policy.allowRepeatedProbing);

  const plannedChecks: PlannedResourceCheck[] = generatePlannedResourceChecks(endpoints, policy);
  const checksToRun = selectedCheckIds?.length
    ? plannedChecks.filter((c) => selectedCheckIds.includes(c.id))
    : plannedChecks;

  const findings: ResourceSecurityFinding[] = [];
  const durations: number[] = [];
  const statusCodes: number[] = [];
  let executedRequests = 0;
  let skippedRequests = 0;
  let executionErrors = 0;
  let rateLimitEncountered = false;
  let consecutive5xxCount = 0;
  let stopReason: string | undefined;
  let interrupted = false;

  const checkExecutionMap = new Set<string>();

  for (const check of checksToRun) {
    // 1. Check user cancellation
    if (isScanCancelled(cancellationToken)) {
      stopReason = "Scan aborted by user cancellation.";
      interrupted = true;
      break;
    }

    // 2. Check budget limit
    if (executedRequests >= requestBudgetLimit) {
      stopReason = `Request budget limit (${requestBudgetLimit}) reached.`;
      break;
    }

    // 3. Find target endpoint
    const ep = endpoints.find(
      (e) =>
        e.operationId === check.targetOperation.operationId ||
        (e.path === check.targetOperation.path && e.method === check.targetOperation.method)
    );

    if (!ep) {
      skippedRequests++;
      continue;
    }

    const opRef: TargetOperationRef = {
      operationId: ep.operationId,
      method: ep.method,
      path: ep.path,
    };

    // ─────────────────────────────────────────────────────────────────────────
    // DOMAIN A: RATE LIMITING ANALYSIS
    // ─────────────────────────────────────────────────────────────────────────
    if (check.securityDomain === "RATE_LIMITING") {
      const quota = policy.documentedQuotaPerMinute;
      // Determine how many sample requests to send (max 3 by default, or quota + 1 if quota specified and small)
      const samplesTarget = quota && allowRepeated ? Math.min(quota + 1, requestBudgetLimit - executedRequests) : 1;

      let lastStatus = 200;
      let lastHeaders: Record<string, string> = {};
      let requestsInBurst = 0;

      for (let i = 0; i < samplesTarget; i++) {
        if (isScanCancelled(cancellationToken)) {
          stopReason = "Scan aborted by user cancellation.";
          interrupted = true;
          break;
        }

        if (executedRequests >= requestBudgetLimit) {
          stopReason = `Request budget limit (${requestBudgetLimit}) reached during rate limit sampling.`;
          break;
        }

        const probeStart = Date.now();
        let resp: TransportResponse;
        try {
          const transportOpts: TransportOptions = {
            url: `${baseUrl}${ep.path}`,
            method: ep.method,
            headers: {
              ...(ep.sampleHeaders || {}),
              "User-Agent": "ApiForge-ResourceScanner/1.0",
            },
            timeoutMs: 4000,
          };
          if (ep.samplePayload && ["POST", "PUT", "PATCH"].includes(ep.method)) {
            transportOpts.body = JSON.stringify(ep.samplePayload);
            transportOpts.headers!["Content-Type"] = "application/json";
          }

          resp = await executeSecureRequest(transportOpts);
          executedRequests++;
          requestsInBurst++;

          const dur = Date.now() - probeStart;
          durations.push(dur);
          statusCodes.push(resp.statusCode);
          lastStatus = resp.statusCode;
          lastHeaders = resp.headers;

          // Latency threshold guard
          if (dur > latencyThresholdMs) {
            stopReason = `Response latency (${dur}ms) exceeded threshold (${latencyThresholdMs}ms); halted to avoid server overload.`;
            break;
          }

          // 5xx consecutive error guard
          if (resp.statusCode >= 500) {
            consecutive5xxCount++;
            if (consecutive5xxCount >= 2) {
              stopReason = "Consecutive 5xx server errors encountered; halted to avoid server disruption.";
              break;
            }
          } else {
            consecutive5xxCount = 0;
          }

          // Immediate stop on 429
          if (resp.statusCode === 429) {
            rateLimitEncountered = true;
            stopReason = "HTTP 429 Rate Limit Encountered; halted immediately to respect server limits.";
            break;
          }

          // Immediate stop on 503
          if (resp.statusCode === 503) {
            stopReason = "HTTP 503 Service Unavailable encountered; halted immediately.";
            break;
          }

          // Small inter-request delay
          if (i < samplesTarget - 1) {
            await delay(60);
          }
        } catch (err: any) {
          executionErrors++;
          findings.push({
            id: `finding-${check.id}-transport-error`,
            checkId: check.id,
            securityDomain: "RATE_LIMITING",
            outcome: "EXECUTION_ERROR",
            severity: "INFO",
            confidence: "LOW",
            title: `Transport Error during Rate Limit Probe for ${ep.method} ${ep.path}`,
            description: `Network or transport failure: ${err?.message || String(err)}`,
            affectedOperation: opRef,
            evidence: {
              evidenceNotes: [String(err)],
            },
            remediation: "Verify API reachability and network connection.",
            owaspCategory: "API4:2023 Unrestricted Resource Consumption",
          });
          break;
        }
      }

      if (requestsInBurst > 0) {
        const rateFindings = analyzeRateLimitResponse(
          opRef,
          check.id,
          lastStatus,
          lastHeaders,
          policy,
          requestsInBurst
        );
        findings.push(...rateFindings);
      }

      checkExecutionMap.add(check.id);
      if (stopReason && (rateLimitEncountered || stopReason.includes("503") || stopReason.includes("threshold") || stopReason.includes("budget"))) {
        break;
      }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // DOMAIN B: PAGINATION & RESPONSE SIZE CONTROLS
    // ─────────────────────────────────────────────────────────────────────────
    else if (check.securityDomain === "PAGINATION_CONTROLS") {
      const paginationParams = ep.paginationParams || detectPaginationParameters(ep.queryParams, ep.requestSchema?.properties as Record<string, any> | undefined);
      const matchedParam = paginationParams.find((p) => check.id.includes(p.name)) || paginationParams[0];

      if (!matchedParam) {
        skippedRequests++;
        continue;
      }

      // Check if schema has declared maximum
      if (matchedParam.declaredMax === undefined) {
        findings.push(
          ...analyzePaginationBoundaries(
            opRef,
            check.id,
            "SCHEMA_MAX_UNDEFINED",
            matchedParam.name,
            0,
            "",
            {},
            undefined
          )
        );
      }

      // Probe 1: Negative pagination boundary (e.g. limit=-1)
      if (executedRequests < requestBudgetLimit && !stopReason) {
        try {
          const sep = ep.path.includes("?") ? "&" : "?";
          const negativeUrl = `${baseUrl}${ep.path}${sep}${matchedParam.name}=-1`;
          const probeStart = Date.now();
          const resp = await executeSecureRequest({
            url: negativeUrl,
            method: ep.method,
            headers: ep.sampleHeaders,
            timeoutMs: 4000,
          });
          executedRequests++;

          const dur = Date.now() - probeStart;
          durations.push(dur);
          statusCodes.push(resp.statusCode);

          if (dur > latencyThresholdMs) {
            stopReason = `Response latency (${dur}ms) exceeded threshold (${latencyThresholdMs}ms); halted.`;
          }
          if (resp.statusCode === 429) {
            rateLimitEncountered = true;
            stopReason = "HTTP 429 Rate Limit Encountered; halted.";
          }

          findings.push(
            ...analyzePaginationBoundaries(
              opRef,
              check.id,
              "NEGATIVE_VALUE",
              matchedParam.name,
              resp.statusCode,
              resp.rawBody,
              resp.headers,
              matchedParam.declaredMax
            )
          );
        } catch (err: any) {
          executionErrors++;
        }
      }

      // Probe 2: Excessive page size probe (e.g. limit=10000)
      if (executedRequests < requestBudgetLimit && !stopReason) {
        try {
          const excessiveVal = (matchedParam.declaredMax ? matchedParam.declaredMax * 10 : 10000);
          const sep = ep.path.includes("?") ? "&" : "?";
          const excessiveUrl = `${baseUrl}${ep.path}${sep}${matchedParam.name}=${excessiveVal}`;
          const probeStart = Date.now();
          const resp = await executeSecureRequest({
            url: excessiveUrl,
            method: ep.method,
            headers: ep.sampleHeaders,
            timeoutMs: 4000,
          });
          executedRequests++;

          const dur = Date.now() - probeStart;
          durations.push(dur);
          statusCodes.push(resp.statusCode);

          if (dur > latencyThresholdMs) {
            stopReason = `Response latency (${dur}ms) exceeded threshold (${latencyThresholdMs}ms); halted.`;
          }
          if (resp.statusCode === 429) {
            rateLimitEncountered = true;
            stopReason = "HTTP 429 Rate Limit Encountered; halted.";
          }

          findings.push(
            ...analyzePaginationBoundaries(
              opRef,
              check.id,
              "EXCESSIVE_VALUE",
              matchedParam.name,
              resp.statusCode,
              resp.rawBody,
              resp.headers,
              matchedParam.declaredMax
            )
          );
        } catch (err: any) {
          executionErrors++;
        }
      }

      checkExecutionMap.add(check.id);
      if (stopReason) break;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // DOMAIN C: REQUEST PAYLOAD RESTRICTIONS
    // ─────────────────────────────────────────────────────────────────────────
    else if (check.securityDomain === "PAYLOAD_RESTRICTIONS") {
      const constraints = ep.payloadConstraints || extractPayloadConstraints(ep.requestSchema);
      const matchedConstraint = constraints.find((c) => check.id.includes(c.property)) || constraints[0];

      if (!matchedConstraint || !["POST", "PUT", "PATCH"].includes(ep.method)) {
        skippedRequests++;
        continue;
      }

      // Generate a small safe boundary probe: limit + 1
      let boundaryPayload: Record<string, any> = {};
      if (ep.samplePayload && typeof ep.samplePayload === "object") {
        boundaryPayload = JSON.parse(JSON.stringify(ep.samplePayload));
      }

      if (matchedConstraint.constraintType === "maxLength") {
        boundaryPayload[matchedConstraint.property] = "A".repeat(matchedConstraint.declaredLimit + 1);
      } else if (matchedConstraint.constraintType === "maxItems") {
        boundaryPayload[matchedConstraint.property] = new Array(matchedConstraint.declaredLimit + 1).fill("item");
      } else if (matchedConstraint.constraintType === "maximum") {
        boundaryPayload[matchedConstraint.property] = matchedConstraint.declaredLimit + 1;
      }

      if (executedRequests < requestBudgetLimit && !stopReason) {
        try {
          const probeStart = Date.now();
          const resp = await executeSecureRequest({
            url: `${baseUrl}${ep.path}`,
            method: ep.method,
            headers: {
              ...(ep.sampleHeaders || {}),
              "Content-Type": "application/json",
            },
            body: JSON.stringify(boundaryPayload),
            timeoutMs: 4000,
          });
          executedRequests++;

          const dur = Date.now() - probeStart;
          durations.push(dur);
          statusCodes.push(resp.statusCode);

          if (dur > latencyThresholdMs) {
            stopReason = `Response latency (${dur}ms) exceeded threshold (${latencyThresholdMs}ms); halted.`;
          }
          if (resp.statusCode === 429) {
            rateLimitEncountered = true;
            stopReason = "HTTP 429 Rate Limit Encountered; halted.";
          }

          findings.push(
            ...analyzePayloadBoundaryResponse(
              opRef,
              check.id,
              matchedConstraint,
              resp.statusCode,
              resp.rawBody
            )
          );
        } catch (err: any) {
          executionErrors++;
        }
      }

      checkExecutionMap.add(check.id);
      if (stopReason) break;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // DOMAIN D: EXPENSIVE OPERATIONS
    // ─────────────────────────────────────────────────────────────────────────
    else if (check.securityDomain === "EXPENSIVE_OPERATIONS") {
      const expensiveMeta = ep.expensiveMeta || classifyExpensiveOperation(ep.path, ep.method, ep.summary, ep.description);

      if (!allowExpensive) {
        // Enforce explicit user approval safeguard: skip execution and report NEEDS_APPROVAL
        skippedRequests++;
        findings.push({
          id: `finding-${check.id}-approval-required`,
          checkId: check.id,
          securityDomain: "EXPENSIVE_OPERATIONS",
          outcome: "NEEDS_APPROVAL",
          severity: "MEDIUM",
          confidence: "HIGH",
          title: `Expensive Operation Gated by Approval Policy (${expensiveMeta.category || "General"})`,
          description: `Operation ${ep.method} ${ep.path} is classified as potentially resource-intensive (${expensiveMeta.detectionReason || "heavy operation"}). Execution was safely withheld pending explicit user authorization.`,
          affectedOperation: opRef,
          evidence: {
            evidenceNotes: [
              `Expensive category: ${expensiveMeta.category}`,
              "Safeguard active: allowExpensiveProbing is false.",
              "Operation skipped to prevent accidental server strain.",
            ],
          },
          remediation: "Review operation resource requirements, verify rate limits, and enable 'Allow Expensive Operations' toggle in the security policy if authorized.",
          owaspCategory: "API4:2023 Unrestricted Resource Consumption",
          cweId: "CWE-400",
        });
        checkExecutionMap.add(check.id);
        continue;
      }

      // If approved, run a single safe probe
      if (executedRequests < requestBudgetLimit && !stopReason) {
        try {
          const probeStart = Date.now();
          const resp = await executeSecureRequest({
            url: `${baseUrl}${ep.path}`,
            method: ep.method,
            headers: ep.sampleHeaders,
            body: ep.samplePayload ? JSON.stringify(ep.samplePayload) : undefined,
            timeoutMs: 4000,
          });
          executedRequests++;

          const dur = Date.now() - probeStart;
          durations.push(dur);
          statusCodes.push(resp.statusCode);

          const rateMeta = parseRateLimitHeaders(resp.headers);
          if (dur > latencyThresholdMs) {
            findings.push({
              id: `finding-${check.id}-expensive-latency-exceeded`,
              checkId: check.id,
              securityDomain: "EXPENSIVE_OPERATIONS",
              outcome: "SUSPICIOUS_INDICATOR",
              severity: "MEDIUM",
              confidence: "HIGH",
              title: `High Execution Latency on Expensive Operation (${dur}ms)`,
              description: `Operation ${ep.method} ${ep.path} took ${dur}ms to respond, exceeding the configured safety threshold of ${latencyThresholdMs}ms.`,
              affectedOperation: opRef,
              evidence: {
                responseStatus: resp.statusCode,
                responseDurationMs: dur,
                evidenceNotes: [`Observed duration ${dur}ms > threshold ${latencyThresholdMs}ms`],
              },
              remediation: "Optimize backend query execution, implement asynchronous processing, caching, or stricter rate limiting.",
              owaspCategory: "API4:2023 Unrestricted Resource Consumption",
              cweId: "CWE-400",
            });
            stopReason = `Expensive operation exceeded latency threshold (${dur}ms > ${latencyThresholdMs}ms); halted.`;
          } else if (!rateMeta.standardHeadersPresent && !rateMeta.legacyHeadersPresent) {
            findings.push({
              id: `finding-${check.id}-expensive-unthrottled`,
              checkId: check.id,
              securityDomain: "EXPENSIVE_OPERATIONS",
              outcome: "SECURITY_RECOMMENDATION",
              severity: "MEDIUM",
              confidence: "MEDIUM",
              title: "Expensive Operation Lacks Rate Limiting Headers",
              description: `Operation ${ep.method} ${ep.path} consumes significant computational resources but does not provide rate limit signaling headers.`,
              affectedOperation: opRef,
              evidence: {
                responseStatus: resp.statusCode,
                responseDurationMs: dur,
              },
              remediation: "Apply granular, lower rate limits to resource-heavy endpoints.",
              owaspCategory: "API4:2023 Unrestricted Resource Consumption",
              cweId: "CWE-770",
            });
          } else {
            findings.push({
              id: `finding-${check.id}-expensive-monitored`,
              checkId: check.id,
              securityDomain: "EXPENSIVE_OPERATIONS",
              outcome: "NO_VULNERABILITY_OBSERVED",
              severity: "INFO",
              confidence: "HIGH",
              title: "Expensive Operation Responded Within Safe Latency Limits",
              description: `Operation ${ep.method} ${ep.path} completed safely in ${dur}ms with status ${resp.statusCode}.`,
              affectedOperation: opRef,
              evidence: {
                responseStatus: resp.statusCode,
                responseDurationMs: dur,
              },
              remediation: "Maintain execution monitoring and concurrency limits.",
              owaspCategory: "API4:2023 Unrestricted Resource Consumption",
              cweId: "CWE-400",
            });
          }
        } catch (err: any) {
          executionErrors++;
        }
      }

      checkExecutionMap.add(check.id);
      if (stopReason) break;
    }
  }

  // Cleanup cancellation token
  cleanupCancellation(cancellationToken);

  // Deduplicate findings by finding.id
  const uniqueFindingsMap = new Map<string, ResourceSecurityFinding>();
  for (const f of findings) {
    if (!uniqueFindingsMap.has(f.id)) {
      uniqueFindingsMap.set(f.id, f);
    }
  }
  const deduplicatedFindings = Array.from(uniqueFindingsMap.values());

  const metrics = calculateObservationalMetrics(
    durations,
    statusCodes,
    skippedRequests,
    rateLimitEncountered,
    stopReason,
    interrupted
  );

  const confirmedCount = deduplicatedFindings.filter((f) => f.outcome === "CONFIRMED_VULNERABILITY").length;
  const suspiciousCount = deduplicatedFindings.filter((f) => f.outcome === "SUSPICIOUS_INDICATOR").length;
  const recommendationCount = deduplicatedFindings.filter((f) => f.outcome === "SECURITY_RECOMMENDATION").length;
  const inconclusiveCount = deduplicatedFindings.filter((f) => f.outcome === "INCONCLUSIVE").length;

  let overallCompliance: "COMPLIANT" | "NEEDS_REVIEW" | "VULNERABLE" = "COMPLIANT";
  if (confirmedCount > 0) {
    overallCompliance = "VULNERABLE";
  } else if (suspiciousCount > 0 || recommendationCount > 0) {
    overallCompliance = "NEEDS_REVIEW";
  }

  const scanDurationMs = Date.now() - startTime;

  const summary: ResourceScanSummary = {
    totalPlannedChecks: plannedChecks.length,
    totalExecutedChecks: checkExecutionMap.size,
    findingsCount: deduplicatedFindings.length,
    confirmedVulnerabilities: confirmedCount,
    suspiciousIndicators: suspiciousCount,
    recommendations: recommendationCount,
    inconclusiveCount,
    executionErrors,
    overallCompliance,
    metrics,
    scanDurationMs,
  };

  return {
    findings: deduplicatedFindings,
    summary,
    plannedChecks,
  };
}
