/**
 * API Forge — Security Misconfiguration Types (Phase 3E-B)
 *
 * Covers OWASP API Security Top 10 API8:2023 — Security Misconfiguration:
 * - CORS Security (Permissive origins, reflection, credentials, null origin, preflight)
 * - Security Headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy)
 * - Cookie Security (Secure, HttpOnly, SameSite, domain/path scope, expiration, session vs preference)
 * - Cache Security (Cache-Control, public vs private, no-store for authenticated data, Vary)
 * - Transport & HTTPS (TLS, HTTP vs HTTPS, plain HTTP auth transmission, HSTS)
 * - Configuration & Debug Disclosure (Server banner, X-Powered-By, debug indicators, verbose errors)
 */

import type { HttpMethod } from "../tester/types";

export type MisconfigCheckDomain =
  | "CORS_CONFIGURATION"
  | "SECURITY_HEADERS"
  | "COOKIE_SECURITY"
  | "CACHE_CONTROL"
  | "TRANSPORT_SECURITY"
  | "CONFIGURATION_DISCLOSURE";

export type MisconfigOutcome =
  | "CONFIRMED_VULNERABILITY"
  | "SUSPICIOUS_INDICATOR"
  | "SECURITY_RECOMMENDATION"
  | "NO_VULNERABILITY_OBSERVED"
  | "INCONCLUSIVE"
  | "NEEDS_POLICY"
  | "NEEDS_CONFIGURATION"
  | "NOT_APPLICABLE"
  | "EXECUTION_ERROR";

export type MisconfigSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type MisconfigConfidence = "CONFIRMED" | "HIGH" | "MEDIUM" | "LOW";

export interface TargetOperationRef {
  operationId: string;
  method: HttpMethod;
  path: string;
}

export interface PlannedMisconfigCheck {
  id: string;
  securityDomain: MisconfigCheckDomain;
  targetOperation: TargetOperationRef;
  generationReason: string;
  requiredConfiguration: string[];
  readinessStatus: "READY" | "NEEDS_POLICY" | "NEEDS_CONFIGURATION" | "NOT_APPLICABLE";
  expectedSecurityBehavior: string;
}

export interface SanitizedEvidence {
  requestMethod?: string;
  requestUrl?: string;
  requestHeaders?: Record<string, string>;
  responseStatus?: number;
  responseHeaders?: Record<string, string>;
  responseSnippet?: string;
  evidenceNotes?: string[];
}

export interface MisconfigSecurityFinding {
  id: string;
  checkId: string;
  securityDomain: MisconfigCheckDomain;
  outcome: MisconfigOutcome;
  severity: MisconfigSeverity;
  confidence: MisconfigConfidence;
  title: string;
  description: string;
  affectedOperation: TargetOperationRef;
  affectedHeaderOrDirective?: string;
  evidence: SanitizedEvidence;
  remediation: string;
  owaspCategory: string; // e.g. "API8:2023 Security Misconfiguration"
  cweId?: string; // e.g. "CWE-942", "CWE-693", "CWE-614", "CWE-525", "CWE-319", "CWE-200"
}

export interface DeploymentEnvironmentPolicy {
  isProduction?: boolean;
  expectedAllowedOrigins?: string[];
  requiresStrictCookies?: boolean;
  requiresHttps?: boolean;
  isPublicApi?: boolean;
}

export interface MisconfigTargetEndpoint {
  operationId: string;
  method: HttpMethod;
  path: string;
  authRequired?: boolean;
  sampleHeaders?: Record<string, string>;
  queryParams?: Record<string, string>;
  samplePayload?: unknown;
  environmentPolicy?: DeploymentEnvironmentPolicy;
}

export interface MisconfigScanRequest {
  baseUrl: string;
  targets: MisconfigTargetEndpoint[];
  enabledDomains?: MisconfigCheckDomain[];
  environmentPolicy?: DeploymentEnvironmentPolicy;
  authHeader?: string;
  requestBudgetLimit?: number; // default bounded requests
  timeoutMs?: number;
}

export interface MisconfigScanSummary {
  totalChecks: number;
  findingsCount: number;
  confirmedVulnerabilities: number;
  suspiciousIndicators: number;
  recommendations: number;
  noVulnerabilityObserved: number;
  notApplicable: number;
  needsPolicyOrConfig: number;
  inconclusive: number;
  executionErrors: number;
  durationMs: number;
  startTime: string;
  endTime: string;
}

export interface MisconfigScanResponse {
  summary: MisconfigScanSummary;
  findings: MisconfigSecurityFinding[];
  plannedChecks: PlannedMisconfigCheck[];
}
