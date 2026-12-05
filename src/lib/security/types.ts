/**
 * API Forge — Authentication Security Testing Types (Phase 3C-A)
 *
 * Defines credential configurations, test identity management,
 * authentication test case structures, and evidence-based result reporting.
 *
 * SECURITY INVARIANTS:
 * - Raw secrets are never serialized into results, logs, or report exports.
 * - Credentials are only attached to requests targeting the configured origin.
 * - Redirect to a different origin strips credentials immediately.
 * - Multiple named identities support dual-identity BOLA tests in future phases.
 */

import type { HttpMethod, SanitizedResponsePreview } from "../tester/types";

// ─────────────────────────────────────────────────────────────────────────────
// CREDENTIAL CONFIGURATION
// ─────────────────────────────────────────────────────────────────────────────

export type AuthScheme = "bearer" | "apiKey" | "basic" | "cookie";

export type ApiKeyLocation = "header" | "query";

export interface BearerCredential {
  scheme: "bearer";
  token: string;
}

export interface ApiKeyCredential {
  scheme: "apiKey";
  location: ApiKeyLocation;
  paramName: string; // e.g. "X-API-Key" or "api_key"
  value: string;
}

export interface BasicCredential {
  scheme: "basic";
  username: string;
  password: string;
}

export interface CookieCredential {
  scheme: "cookie";
  cookieName: string;
  cookieValue: string;
}

export type Credential =
  | BearerCredential
  | ApiKeyCredential
  | BasicCredential
  | CookieCredential;

/**
 * A named test identity with associated credentials.
 * Supports multiple identities for future dual-identity authorization testing.
 */
export interface TestIdentity {
  id: string;
  name: string; // Human-readable label: "Admin Account", "Regular User", etc.
  credential: Credential;
}

// ─────────────────────────────────────────────────────────────────────────────
// AUTHENTICATION TEST CONFIGURATION
// ─────────────────────────────────────────────────────────────────────────────

export type AuthTestType =
  | "missing-credentials"     // A: Send request with no authentication at all
  | "invalid-credentials";    // B: Send request with a controlled invalid credential

export interface AuthTestTarget {
  operationId: string;
  method: HttpMethod;
  path: string;
  /** Fixture for path parameters (e.g. {id} → "1") */
  pathParams?: Record<string, string | number>;
  /** Query parameters required for the request to be structurally valid */
  queryParams?: Record<string, string | number | boolean>;
  /** Request body for POST/PUT/PATCH endpoints */
  body?: unknown;
  /** Policy expectation: "PROTECTED" (default) or "PUBLIC" */
  expectedPolicy?: "PROTECTED" | "PUBLIC";
  /** Explicitly marks whether endpoint is public */
  isPublic?: boolean;
}

export interface AuthTestRequest {
  baseUrl: string;
  targets: AuthTestTarget[];
  identity: TestIdentity;
  tests: AuthTestType[];
  timeoutMs?: number;
}

// ─────────────────────────────────────────────────────────────────────────────
// AUTHENTICATION TEST RESULTS
// ─────────────────────────────────────────────────────────────────────────────

export type AuthTestVerdict =
  | "SECURE"         // Endpoint correctly rejected the request (401/403 or app-level auth error)
  | "VULNERABLE"     // Endpoint allowed unauthorized access to protected data/features
  | "POTENTIAL"      // Ambiguous success (HTTP 200 without clear proof of protected data leakage)
  | "INCONCLUSIVE"   // Could not determine (e.g. server error, timeout, non-2xx baseline)
  | "ERROR";         // Transport or configuration failure

export type AuthFindingSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface AuthTestResult {
  id: string;
  operationId: string;
  method: HttpMethod;
  path: string;
  url: string;
  testType: AuthTestType;
  verdict: AuthTestVerdict;
  severity: AuthFindingSeverity;

  // Baseline (authenticated request)
  baselineStatus: number | null;
  baselineDurationMs: number;

  // Probe (unauthenticated or invalid credential request)
  probeStatus: number | null;
  probeDurationMs: number;

  // Analysis
  description: string;
  evidence: string;
  recommendation: string;
  evidenceMarkers?: string[];

  // Response previews (credentials already redacted by transport layer)
  baselinePreview?: SanitizedResponsePreview;
  probePreview?: SanitizedResponsePreview;

  // Metadata
  identityName: string; // which test identity was used as baseline
  timestamp: string;
}

export interface AuthTestSuiteSummary {
  total: number;
  secure: number;
  vulnerable: number;
  potential: number;
  inconclusive: number;
  errors: number;
  durationMs: number;
  startTime: string;
  endTime: string;
}

export interface AuthTestSuiteResponse {
  success: boolean;
  summary: AuthTestSuiteSummary;
  results: AuthTestResult[];
  error?: string;
}

// ─────────────────────────────────────────────────────────────────────────────
// CREDENTIAL DISPLAY HELPERS (never expose raw secrets)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Returns a safe display label for a credential without exposing secrets.
 */
export function describeCredential(cred: Credential): string {
  switch (cred.scheme) {
    case "bearer":
      return `Bearer Token (${cred.token.length} chars)`;
    case "apiKey":
      return `API Key in ${cred.location} [${cred.paramName}]`;
    case "basic":
      return `Basic Auth (${cred.username})`;
    case "cookie":
      return `Cookie [${cred.cookieName}]`;
  }
}
