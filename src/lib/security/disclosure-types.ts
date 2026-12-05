/**
 * API Forge — Sensitive Data Exposure & Information Disclosure Scanner Types (Phase 3E-A)
 *
 * Implements models for detecting:
 * - Passwords, password hashes, and cryptographic material
 * - API keys, access tokens, and cloud credentials
 * - PII (Social Security, national IDs, email/phone combinations)
 * - Financial information (credit card PANs with Luhn verification, banking details)
 * - Excessive data exposure (responses containing properties exceeding declared schemas or visibility policies)
 * - Internal application error & configuration disclosure
 *
 * SECURITY INVARIANTS:
 * - Redaction-first: Raw credentials or secrets are never retained in findings, logs, or reports.
 * - Non-destructive: Read-only inspection; no credential replay or external verification.
 * - Context-aware: Distinguishes legitimate authentication responses, synthetic placeholders, and public IDs.
 */

import type { HttpMethod, SanitizedResponsePreview } from "../tester/types";
import type { TestIdentity } from "./types";

export type PropertyVisibilityPolicy = "public" | "restricted" | "confidential" | "internal";

// ─────────────────────────────────────────────────────────────────────────────
// SENSITIVE DATA CATEGORIES
// ─────────────────────────────────────────────────────────────────────────────

export type SensitiveDataCategory =
  | "PASSWORD_OR_HASH"        // Raw password, bcrypt, argon2, md5, sha256 hash
  | "API_KEY"                 // AWS, Stripe, GitHub, generic API keys
  | "ACCESS_TOKEN"            // Bearer token, JWT, OAuth refresh token
  | "PRIVATE_KEY"             // RSA, EC, PGP private key headers
  | "DATABASE_CONNECTION"     // postgres://, mongodb://, mysql://, redis://
  | "CLOUD_CREDENTIAL"        // Cloud secret keys, IAM credentials
  | "SESSION_IDENTIFIER"      // Session IDs exposed in response bodies
  | "PII_PERSONAL_DATA"       // SSN, National ID, sensitive personal identifiers
  | "FINANCIAL_DATA"          // Credit card PANs (Luhn-verified), bank account numbers
  | "INTERNAL_CONFIG"         // RFC 1918 IPs, internal service URLs, debug env vars
  | "EXCESSIVE_PROPERTY"      // Unexpected sensitive/internal property beyond schema or policy
  | "ERROR_DEBUG_DISCLOSURE"; // Unhandled stack traces, raw SQL queries, runtime leaks

// ─────────────────────────────────────────────────────────────────────────────
// FINDING CLASSIFICATION & OUTCOME
// ─────────────────────────────────────────────────────────────────────────────

export type DisclosureOutcome =
  | "CONFIRMED_UNAUTHORIZED_DISCLOSURE" // Violated access boundary or exposed live secret
  | "SENSITIVE_DATA_INDICATOR"          // Credential pattern found, requires verification
  | "INFORMATION_DISCLOSURE"             // Stack trace, internal path, or debug leak
  | "NO_VULNERABILITY_OBSERVED"          // Clean response, legitimate token route, or safe mask
  | "INCONCLUSIVE"                       // Endpoint unreachable or baseline failed
  | "NEEDS_POLICY"                       // Undocumented property requires explicit visibility policy
  | "NEEDS_AUTH_CONTEXT"                 // Check requires differential multi-identity context
  | "NEEDS_FIXTURE"                      // Check requires configured fixture record
  | "NOT_APPLICABLE"                     // Operation does not return properties or data
  | "ERROR";                             // Transport or execution error

export type DisclosureSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type DisclosureConfidence = "HIGH" | "MEDIUM" | "LOW";

export type DisclosureReadiness =
  | "READY"
  | "NEEDS_POLICY"
  | "NEEDS_AUTH_CONTEXT"
  | "NEEDS_FIXTURE"
  | "NOT_APPLICABLE";

// ─────────────────────────────────────────────────────────────────────────────
// REDACTED EVIDENCE & MATCH DETAILS
// ─────────────────────────────────────────────────────────────────────────────

export interface RedactedSecretMatch {
  category: SensitiveDataCategory;
  fieldPath: string; // e.g. "user.profile.billing.card_number" or "headers.authorization"
  redactedValue: string; // e.g. "sk_live_...[REDACTED]...4a2b" or "4532-****-****-1234"
  ruleId: string;
  ruleName: string;
  isSyntheticPlaceholder: boolean;
  isLegitimateAuthToken: boolean;
  isPublicIdentifier: boolean;
}

export interface DisclosureSecurityFinding {
  id: string;
  targetOperationId: string;
  method: HttpMethod;
  path: string;
  outcome: DisclosureOutcome;
  category: SensitiveDataCategory;
  severity: DisclosureSeverity;
  confidence: DisclosureConfidence;
  title: string;
  description: string;
  affectedFieldPath: string;
  redactedEvidence: string;
  remediation: string;
  owaspCategory: string; // e.g. "API3:2023 - Broken Object Property Level Authorization"
  
  // Context of discovery
  authContextUsed?: string; // e.g. "Unauthenticated" or "User B (Non-Owner)"
  responseStatusCode: number | null;
  responseDurationMs: number;
  preview?: SanitizedResponsePreview;
  
  matches: RedactedSecretMatch[];
  timestamp: string;
}

// ─────────────────────────────────────────────────────────────────────────────
// GENERIC CHECK PLANNING (Section 7)
// ─────────────────────────────────────────────────────────────────────────────

export interface PlannedDisclosureCheck {
  id: string;
  securityDomain: string; // e.g. "SENSITIVE_DATA_EXPOSURE", "EXCESSIVE_DATA_EXPOSURE"
  targetOperation: {
    operationId: string;
    method: HttpMethod;
    path: string;
  };
  generationReason: string;
  requiredConfiguration: string[];
  readinessStatus: DisclosureReadiness;
  expectedSecurityBehavior: string;
}

// ─────────────────────────────────────────────────────────────────────────────
// SCAN REQUEST & RESPONSE
// ─────────────────────────────────────────────────────────────────────────────

export interface DisclosureTargetEndpoint {
  operationId: string;
  method: HttpMethod;
  path: string;
  pathParams?: Record<string, string | number>;
  queryParams?: Record<string, string | number | boolean>;
  headers?: Record<string, string>;
  body?: unknown;
  isPublic?: boolean;
  isAuthRoute?: boolean; // e.g. POST /api/auth/login where token is expected
  expectedVisibilityPolicy?: Record<string, PropertyVisibilityPolicy>;
}

export interface DisclosureScanRequest {
  baseUrl: string;
  targets: DisclosureTargetEndpoint[];
  primaryIdentity?: TestIdentity; // Authenticated user
  secondaryIdentity?: TestIdentity; // Non-owner / ordinary user
  elevatedIdentity?: TestIdentity; // Admin user
  includeUnauthenticated?: boolean; // Run without credentials
  enabledCategories?: SensitiveDataCategory[];
  timeoutMs?: number;
  maxResponseBytes?: number;
  requestBudgetLimit?: number;
}

export interface DisclosureScanSummary {
  totalChecks: number;
  confirmedUnauthorized: number;
  sensitiveIndicators: number;
  infoDisclosures: number;
  cleanCount: number;
  needsPolicyCount: number;
  needsAuthContextCount: number;
  inconclusiveCount: number;
  errorsCount: number;
  durationMs: number;
  startTime: string;
  endTime: string;
}

export interface DisclosureScanResponse {
  success: boolean;
  summary: DisclosureScanSummary;
  findings: DisclosureSecurityFinding[];
  plannedChecks?: PlannedDisclosureCheck[];
  error?: string;
}
