/**
 * API Forge — Authorization & BOLA/IDOR Security Testing Types (Phase 3C-B)
 *
 * Implements strict, evidence-based authorization vulnerability types:
 * - OWASP API1:2023: Broken Object Level Authorization (BOLA / IDOR)
 * - OWASP API5:2023: Broken Function Level Authorization (BFLA / Privilege Escalation)
 * - OWASP API3:2023: Broken Object Property Level Authorization (BOPLA / Mass Assignment)
 *
 * SECURITY INVARIANTS:
 * - Requires explicit user-supplied resource ownership and role mappings.
 * - Never infers ownership or vulnerability solely from HTTP 200.
 * - Raw credentials and private session tokens are never logged or exposed.
 * - Mutation checks require explicit user approval (confirmedMutationApproved = true).
 */

import type { HttpMethod, SanitizedResponsePreview } from "../tester/types";
import type { TestIdentity, Credential } from "./types";

// ─────────────────────────────────────────────────────────────────────────────
// AUTHORIZATION TESTING CONTEXT & IDENTITIES
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Expected access policy for an object endpoint.
 * - OWNER_ONLY: Only the identity that owns the resource may access it.
 * - PUBLIC_READ: Read operations are intentionally public.
 * - ROLE_RESTRICTED: Access requires specific roles regardless of identity.
 */
export type ExpectedAccessPolicy = "OWNER_ONLY" | "PUBLIC_READ" | "ROLE_RESTRICTED";

/**
 * Resource ownership mapping configured by the user.
 * Explicitly binds which resource ID belongs to which test identity.
 */
export interface ResourceOwnershipMapping {
  id: string;
  resourceName: string; // e.g. "documents", "books", "orders"
  pathPattern: string;  // e.g. "/api/documents/{id}"
  method: HttpMethod;
  userA_ResourceId: string | number; // Resource owned by User A
  userB_ResourceId: string | number; // Resource owned by User B
  expectedPolicy: ExpectedAccessPolicy;
  /** Optional body for mutation operations */
  sampleBody?: unknown;
}

/**
 * Function-level authorization (BFLA) target definition.
 */
export interface FunctionLevelTarget {
  id: string;
  operationId: string;
  name: string;
  path: string;
  method: HttpMethod;
  requiredRole: string; // e.g. "admin", "manager", "superadmin"
  pathParams?: Record<string, string | number>;
  description?: string;
  sampleBody?: unknown;
}

/**
 * Property-level authorization (BOPLA) target definition.
 */
export interface PropertyLevelTarget {
  id: string;
  operationId: string;
  name: string;
  path: string;
  method: HttpMethod; // PUT, PATCH, POST
  resourceId?: string | number;
  pathParams?: Record<string, string | number>;
  protectedProperties: string[]; // e.g. ["role", "is_admin", "balance", "permissions"]
  tamperedPayload: Record<string, unknown>; // e.g. { "role": "admin", "is_admin": true }
  /** Optional GET path to verify if the property was actually persisted in backend storage */
  verificationPath?: string;
  confirmedMutationApproved: boolean; // Required safety confirmation
}

/**
 * Comprehensive authorization test suite request.
 */
export interface AuthzTestSuiteRequest {
  baseUrl: string;
  identityA: TestIdentity; // Primary tenant (User A)
  identityB: TestIdentity; // Secondary tenant (User B)
  adminIdentity?: TestIdentity; // Optional elevated identity (Administrator)
  
  // Test categories to run
  runBolaTests?: boolean;
  runBflaTests?: boolean;
  runBoplaTests?: boolean;

  // Configurations
  bolaTargets?: ResourceOwnershipMapping[];
  bflaTargets?: FunctionLevelTarget[];
  boplaTargets?: PropertyLevelTarget[];

  timeoutMs?: number;
}

// ─────────────────────────────────────────────────────────────────────────────
// AUTHORIZATION TEST FINDINGS & VERDICTS
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Real authorization finding status:
 * - CONFIRMED: Irrefutable evidence of unauthorized cross-user access or privilege escalation.
 * - POTENTIAL: Endpoint returned 200 without proper authorization check, but response lacks private data markers.
 * - NOT_CONFIRMED: Access was properly restricted (HTTP 401/403/404) or intentionally public.
 * - INCONCLUSIVE: Baseline requests failed, preventing comparative authorization determination.
 * - ERROR: Transport, network, or invalid configuration error.
 */
export type AuthzVerdict =
  | "CONFIRMED"
  | "POTENTIAL"
  | "NOT_CONFIRMED"
  | "INCONCLUSIVE"
  | "ERROR";

export type AuthzVulnerabilityType =
  | "BOLA_IDOR"
  | "BFLA_PRIVILEGE_ESCALATION"
  | "BOPLA_MASS_ASSIGNMENT";

export type AuthzSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface ComparativeExecutionTrace {
  identityName: string;
  requestDescription: string;
  url: string;
  method: HttpMethod;
  httpStatus: number | null;
  durationMs: number;
  preview?: SanitizedResponsePreview;
}

export interface AuthzTestResult {
  id: string;
  targetId: string;
  targetPath: string;
  method: HttpMethod;
  vulnerabilityType: AuthzVulnerabilityType;
  owaspCategory: string; // e.g. "API1:2023 - Broken Object Level Authorization"
  verdict: AuthzVerdict;
  severity: AuthzSeverity;
  title: string;
  description: string;
  evidence: string;
  remediation: string;

  // Comparative traces establishing baseline vs probe
  baselineTraceA?: ComparativeExecutionTrace; // User A on Resource A (or Admin on Admin endpoint)
  baselineTraceB?: ComparativeExecutionTrace; // User B on Resource B
  probeTrace: ComparativeExecutionTrace;      // Cross-access or lower-privileged probe

  // Specific evidence markers
  exposedDataDetected?: string[]; // Specific private identifiers/properties found in probe response
  stateChangedDetected?: boolean; // Whether backend state was altered inappropriately

  timestamp: string;
}

export interface AuthzTestSuiteSummary {
  total: number;
  confirmed: number;
  potential: number;
  notConfirmed: number;
  inconclusive: number;
  errors: number;
  durationMs: number;
  startTime: string;
  endTime: string;
}

export interface AuthzTestSuiteResponse {
  success: boolean;
  summary: AuthzTestSuiteSummary;
  results: AuthzTestResult[];
  error?: string;
}
