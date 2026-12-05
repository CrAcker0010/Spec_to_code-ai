/**
 * API Forge — Unrestricted Resource Consumption Security Types (Phase 3F)
 *
 * Covers OWASP API Security Top 10 API4:2023 — Unrestricted Resource Consumption:
 * - Rate Limiting Analysis (HTTP 429, Retry-After, RateLimit-*, X-RateLimit-*, quota compliance vs absence)
 * - Pagination & Response Size Controls (limit, pageSize, offset, boundaries: negative, excessive, unpaginated)
 * - Request Payload Restrictions (maxLength, maxItems, maxProperties, maximum safe boundary checks)
 * - Expensive Operation Analysis (search, export, batch, bulk, AI/compute, approval enforcement)
 * - Response Timing & Bounded Observational Metrics (latency distribution, strict non-DoS safeguards)
 */

import type { HttpMethod } from "../tester/types";

export type ResourceCheckDomain =
  | "RATE_LIMITING"
  | "PAGINATION_CONTROLS"
  | "PAYLOAD_RESTRICTIONS"
  | "EXPENSIVE_OPERATIONS"
  | "RESPONSE_RELIABILITY";

export type ResourceOutcome =
  | "CONFIRMED_VULNERABILITY"
  | "SUSPICIOUS_INDICATOR"
  | "SECURITY_RECOMMENDATION"
  | "NO_VULNERABILITY_OBSERVED"
  | "INCONCLUSIVE"
  | "NEEDS_POLICY"
  | "NEEDS_APPROVAL"
  | "NEEDS_FIXTURE"
  | "NOT_APPLICABLE"
  | "EXECUTION_ERROR";

export type ResourceSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type ResourceConfidence = "CONFIRMED" | "HIGH" | "MEDIUM" | "LOW";

export interface TargetOperationRef {
  operationId: string;
  method: HttpMethod;
  path: string;
}

export interface RateLimitHeaders {
  limit?: number;
  remaining?: number;
  reset?: number; // seconds or unix timestamp
  retryAfter?: number; // seconds
  retryAfterRaw?: string;
  policy?: string;
  standardHeadersPresent: boolean;
  legacyHeadersPresent: boolean;
  allRawHeaders: Record<string, string>;
}

export type PaginationModel = "page-size" | "offset-limit" | "cursor" | "page-number" | "unknown";

export interface PaginationParameterMeta {
  name: string;
  in: "query" | "header" | "path" | "body";
  type: string;
  model: PaginationModel;
  declaredMax?: number;
  declaredDefault?: number;
  minimum?: number;
}

export interface PayloadConstraintMeta {
  property: string;
  constraintType: "maxLength" | "maxItems" | "maxProperties" | "maximum";
  declaredLimit: number;
}

export interface ExpensiveOperationMeta {
  isExpensive: boolean;
  category?: "search" | "export_report" | "bulk_batch" | "file_processing" | "ai_compute";
  detectionReason?: string;
}

export interface ResourceSecurityPolicy {
  documentedQuotaPerMinute?: number;
  documentedMaxPageSize?: number;
  maxPayloadSizeBytes?: number;
  allowExpensiveProbing?: boolean;
  allowRepeatedProbing?: boolean;
  latencyThresholdMs?: number; // Default e.g. 4000ms
  requestBudget?: number; // Default 10, Max 30
  concurrencyLimit?: number; // Default 1, Max 2
}

export interface PlannedResourceCheck {
  id: string;
  securityDomain: ResourceCheckDomain;
  targetOperation: TargetOperationRef;
  generationReason: string;
  readinessStatus: "READY" | "NEEDS_POLICY" | "NEEDS_APPROVAL" | "NEEDS_FIXTURE" | "NOT_APPLICABLE";
  requiredPolicy?: string[];
  requiresApproval?: boolean;
  estimatedRequests: number;
  expectedBehavior: string;
  safeguards: string[];
}

export interface ResourceSanitizedEvidence {
  requestMethod?: string;
  requestUrl?: string;
  requestHeaders?: Record<string, string>;
  requestPayloadSummary?: string;
  responseStatus?: number;
  responseHeaders?: Record<string, string>;
  responseSnippet?: string;
  responseDurationMs?: number;
  rateLimitHeaders?: Partial<RateLimitHeaders>;
  evidenceNotes?: string[];
}

export interface ResourceObservationalMetrics {
  requestsExecuted: number;
  requestsSkipped: number;
  durationsMs: number[];
  minLatencyMs: number;
  maxLatencyMs: number;
  medianLatencyMs: number;
  statusDistribution: Record<number, number>;
  rateLimitEncountered: boolean;
  stopReason?: string;
  interrupted: boolean;
}

export interface ResourceSecurityFinding {
  id: string;
  checkId: string;
  securityDomain: ResourceCheckDomain;
  outcome: ResourceOutcome;
  severity: ResourceSeverity;
  confidence: ResourceConfidence;
  title: string;
  description: string;
  affectedOperation: TargetOperationRef;
  affectedParameterOrHeader?: string;
  evidence: ResourceSanitizedEvidence;
  metrics?: Partial<ResourceObservationalMetrics>;
  remediation: string;
  owaspCategory: string; // "API4:2023 Unrestricted Resource Consumption"
  cweId?: string; // e.g. "CWE-770", "CWE-400", "CWE-799", "CWE-1050"
}

export interface ResourceTargetEndpoint {
  operationId: string;
  method: HttpMethod;
  path: string;
  summary?: string;
  description?: string;
  authRequired?: boolean;
  sampleHeaders?: Record<string, string>;
  queryParams?: Record<string, string>;
  samplePayload?: unknown;
  requestSchema?: Record<string, unknown>;
  responseSchema?: Record<string, unknown>;
  paginationParams?: PaginationParameterMeta[];
  payloadConstraints?: PayloadConstraintMeta[];
  expensiveMeta?: ExpensiveOperationMeta;
}

export interface ResourceScanRequest {
  baseUrl: string;
  endpoints: ResourceTargetEndpoint[];
  policy?: ResourceSecurityPolicy;
  selectedCheckIds?: string[];
  cancellationToken?: string;
}

export interface ResourceScanSummary {
  totalPlannedChecks: number;
  totalExecutedChecks: number;
  findingsCount: number;
  confirmedVulnerabilities: number;
  suspiciousIndicators: number;
  recommendations: number;
  inconclusiveCount: number;
  executionErrors: number;
  overallCompliance: "COMPLIANT" | "NEEDS_REVIEW" | "VULNERABLE";
  metrics: ResourceObservationalMetrics;
  scanDurationMs: number;
}

export interface ResourceScanResponse {
  findings: ResourceSecurityFinding[];
  summary: ResourceScanSummary;
  plannedChecks: PlannedResourceCheck[];
}
