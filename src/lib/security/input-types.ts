/**
 * API Forge — Input & Injection Security Testing Types (Phase 3D-A)
 *
 * Defines models, check categories, discovered input representations,
 * comparative execution traces, and evidence-based finding classifications.
 *
 * SECURITY INVARIANTS:
 * - Baseline-first: Valid baselines required before testing mutations.
 * - Negative-test execution path: Allows intentionally invalid schema inputs to test server validation.
 * - Strict classification: Distinguishes Contract Violation vs Info Disclosure vs Vulnerability.
 * - Never claims SQLi from HTTP 500 or error alone (marked POTENTIAL / INFO_DISCLOSURE unless confirmed).
 * - Safe mutations only: No destructive queries, no time delay amplification, no data exfiltration.
 * - Mutations require explicit per-operation operator confirmation (confirmedMutationApproved).
 */

import type { HttpMethod, SanitizedResponsePreview } from "../tester/types";
import type { TestIdentity } from "./types";

// ─────────────────────────────────────────────────────────────────────────────
// CHECK CATEGORIES & INPUT LOCATIONS
// ─────────────────────────────────────────────────────────────────────────────

export type InputCheckCategory =
  | "SQLI_INDICATOR"
  | "NOSQLI_INDICATOR"
  | "TYPE_CONFUSION"
  | "SCHEMA_VALIDATION_BYPASS"
  | "NESTED_OBJECT_HANDLING"
  | "ARRAY_HANDLING"
  | "BOUNDARY_VALIDATION"
  | "ERROR_DISCLOSURE"
  | "COMMAND_INJECTION_INDICATOR"
  | "TEMPLATE_INJECTION_INDICATOR"
  | "PATH_TRAVERSAL_INDICATOR"
  | "HEADER_INJECTION_INDICATOR"
  | "PARSER_CONFUSION";

export type InputLocation = "query" | "path" | "body" | "header";

export type InputSchemaType =
  | "string"
  | "number"
  | "integer"
  | "boolean"
  | "array"
  | "object"
  | "unknown";

export type InputOrigin = "AUTO_GENERATED" | "MANUAL" | "DEMO_PRESET";

/**
 * A testable input discovered dynamically from OpenAPI schemas or modeled manually.
 */
export interface DiscoveredInputField {
  id: string; // e.g. "param-query-search" or "body-user-role"
  name: string; // Parameter name or field name
  location: InputLocation;
  jsonPath?: string; // Dot notation path for nested JSON bodies, e.g. "user.profile.age"
  schemaType: InputSchemaType;
  required: boolean;
  format?: string;
  enum?: unknown[];
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  sampleValidValue: unknown;
  origin: InputOrigin;
  applicableChecks: InputCheckCategory[];
}

/**
 * Target endpoint with discovered inputs and initial fixtures.
 */
export interface InputTargetEndpoint {
  operationId: string;
  method: HttpMethod;
  path: string;
  pathParams?: Record<string, string | number>;
  queryParams?: Record<string, string | number | boolean>;
  headers?: Record<string, string>;
  body?: unknown;
  inputs: DiscoveredInputField[];
  isPublic?: boolean;
  confirmedMutationApproved?: boolean; // Required safety confirmation for POST/PUT/PATCH/DELETE
  disposableFixturePath?: string; // Configured safe test fixture path for path traversal checks
  disposableFixtureCanary?: string; // Expected safe canary text inside disposable test fixture
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTION TRACES
// ─────────────────────────────────────────────────────────────────────────────

export interface InputExecutionTrace {
  description: string;
  url: string;
  method: HttpMethod;
  httpStatus: number | null;
  durationMs: number;
  requestHeaders?: Record<string, string>;
  responseHeaders?: Record<string, string>;
  requestBodyPreview?: string;
  preview?: SanitizedResponsePreview;
  rawBodyLength?: number;
}

// ─────────────────────────────────────────────────────────────────────────────
// FINDINGS & OUTCOMES
// ─────────────────────────────────────────────────────────────────────────────

export type InputSecurityOutcome =
  | "CONFIRMED"       // Reproducible evidence of security-relevant unauthorized behavior
  | "POTENTIAL"       // Anomaly or error detected requiring human verification
  | "NOT_CONFIRMED"   // Endpoint safely rejected or handled the mutated input
  | "INCONCLUSIVE"    // Baseline failed or transport error prevented determination
  | "NEEDS_FIXTURE"   // Check skipped or paused because required disposable fixture is not configured
  | "NOT_APPLICABLE"  // Input does not meet criteria for this check
  | "ERROR";          // Configuration or fatal network error

export type CheckReadiness =
  | "READY"
  | "NEEDS_FIXTURE"
  | "NEEDS_MUTATION_APPROVAL"
  | "NOT_APPLICABLE";

/**
 * Pre-execution plan item dynamically generated for discovered inputs.
 */
export interface PlannedSecurityCheck {
  id: string;
  securityDomain: InputCheckCategory;
  targetOperation: {
    operationId: string;
    method: HttpMethod;
    path: string;
  };
  inputLocation: InputLocation;
  inputName: string;
  jsonPath?: string;
  generationReason: string;
  requiredFixtures: string[];
  readinessStatus: CheckReadiness;
  expectedSecurityBehavior: string;
}

export type InputFindingClassification =
  | "VULNERABILITY"        // Real security flaw (e.g. unsafe query interpretation, bypass)
  | "CONTRACT_VIOLATION"   // Schema/HTTP contract mismatch without immediate exploitability
  | "INFO_DISCLOSURE"      // Leakage of internal errors, DB engines, or stack traces
  | "TRANSPORT_FAILURE";   // Timeout or unreachable server

export type InputSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type InputConfidence = "HIGH" | "MEDIUM" | "LOW";

export interface InputSecurityFinding {
  id: string;
  targetOperationId: string;
  method: HttpMethod;
  path: string;
  inputLocation: InputLocation;
  inputName: string;
  jsonPath?: string;
  checkCategory: InputCheckCategory;
  outcome: InputSecurityOutcome;
  classification: InputFindingClassification;
  severity: InputSeverity;
  confidence: InputConfidence;
  title: string;
  description: string;
  evidence: string;
  remediation: string;
  reproductionSteps: string[];
  owaspCategory?: string;

  // Baseline vs Mutated Traces
  baselineTrace: InputExecutionTrace;
  mutatedTrace: InputExecutionTrace;
  controlTrace?: InputExecutionTrace;

  timestamp: string;
}

// ─────────────────────────────────────────────────────────────────────────────
// SUITE REQUEST & RESPONSE
// ─────────────────────────────────────────────────────────────────────────────

export interface InputSecuritySuiteRequest {
  baseUrl: string;
  identity?: TestIdentity; // Optional authentication context
  targets: InputTargetEndpoint[];
  enabledCategories?: InputCheckCategory[];
  confirmedMutationApproved?: boolean; // Global safety gate for mutation methods
  timeoutMs?: number;
  requestBudgetLimit?: number; // Maximum requests allowed across suite
}

export interface InputSecuritySuiteSummary {
  totalChecks: number;
  confirmed: number;
  potential: number;
  notConfirmed: number;
  inconclusive: number;
  needsFixture: number;
  errors: number;
  vulnerabilitiesCount: number;
  contractViolationsCount: number;
  infoDisclosuresCount: number;
  durationMs: number;
  startTime: string;
  endTime: string;
}

export interface InputSecuritySuiteResponse {
  success: boolean;
  summary: InputSecuritySuiteSummary;
  findings: InputSecurityFinding[];
  plannedChecks?: PlannedSecurityCheck[];
  error?: string;
}
