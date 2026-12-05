/**
 * API Forge — Domain Registry & Testing Architecture Types (Phase 3B -> Phase 3H)
 *
 * Provides extensible metadata for testing domains, test origins,
 * readiness states, execution results, and security finding classifications.
 */

export type DomainImplementationStatus = "AVAILABLE" | "PLANNED" | "EXPERIMENTAL";

export type DomainCategory = "core" | "security" | "reporting";

export type TestOrigin =
  | "DEMO_PRESET"       // Hardcoded example / controlled fixture
  | "AUTO_GENERATED"     // Created dynamically from an OpenAPI specification
  | "MANUAL"             // User-configured test definition
  | "SECURITY_CANDIDATE" // Proposed security check / opportunity (not confirmed vulnerability)
  | "VERIFIED_FINDING";  // Confirmed vulnerability demonstrated by empirical evidence

export type TestReadinessState =
  | "READY"
  | "NEEDS_FIXTURE"
  | "NEEDS_AUTH"
  | "NEEDS_POLICY"
  | "NEEDS_AUTHORIZATION_CONTEXT"
  | "REQUIRES_CONFIRMATION"
  | "UNSUPPORTED";

export type ExecutionStatus =
  | "PASS"
  | "FAIL"
  | "ERROR"
  | "SKIPPED"
  | "INCONCLUSIVE";

export type SecurityFindingSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type SecurityFindingStatus =
  | "CONFIRMED"
  | "POTENTIAL"
  | "NOT_CONFIRMED"
  | "INCONCLUSIVE";

export interface TestingDomain {
  id: string;
  displayName: string;
  shortName: string;
  category: DomainCategory;
  phase: string;
  status: DomainImplementationStatus;
  description: string;
  details: string;
  supportedTypes: string[];
  prerequisites: string[];
  findingCategories?: string[];
  owaspReference?: string;
  defaultEnabled?: boolean;
}

export interface ConnectivityCheckResult {
  reachable: boolean;
  statusCode?: number;
  latencyMs?: number;
  error?: string;
  friendlyMessage?: string;
  technicalDetails?: string;
  checkedAt: string;
}

// Re-export discovery and planning types for convenient domain consumption
export type {
  DiscoveryMode,
  AuthSchemeType,
  ManualParameterDefinition,
  ManualEndpointDefinition,
  ApiInventoryItem,
  ApiInventory,
  TestReadiness,
  SecurityCategory,
  PlannedTest,
  SecurityTestOpportunity,
  TestPlanSummary,
  TestPlan,
  UrlDiscoveryProbe,
  UrlDiscoveryResult,
} from "../discovery/types";

// Re-export authentication security testing types (Phase 3C-A)
export type {
  AuthScheme,
  ApiKeyLocation,
  BearerCredential,
  ApiKeyCredential,
  BasicCredential,
  CookieCredential,
  Credential,
  TestIdentity,
  AuthTestType,
  AuthTestTarget,
  AuthTestRequest,
  AuthTestVerdict,
  AuthFindingSeverity,
  AuthTestResult,
  AuthTestSuiteSummary,
  AuthTestSuiteResponse,
} from "../security/types";
export { describeCredential } from "../security/types";

// Re-export authorization & BOLA security testing types (Phase 3C-B)
export type {
  ExpectedAccessPolicy,
  ResourceOwnershipMapping,
  FunctionLevelTarget,
  PropertyLevelTarget,
  AuthzTestSuiteRequest,
  AuthzVerdict,
  AuthzVulnerabilityType,
  AuthzSeverity,
  ComparativeExecutionTrace,
  AuthzTestResult,
  AuthzTestSuiteSummary,
  AuthzTestSuiteResponse,
} from "../security/authz-types";

// Re-export Phase 3D-A Input Security Types
export type {
  InputCheckCategory,
  InputLocation,
  InputSchemaType,
  InputOrigin,
  DiscoveredInputField,
  InputTargetEndpoint,
  InputExecutionTrace,
  InputSecurityOutcome,
  InputFindingClassification,
  InputSeverity,
  InputConfidence,
  InputSecurityFinding,
  InputSecuritySuiteRequest,
  InputSecuritySuiteSummary,
  InputSecuritySuiteResponse,
} from "../security/input-types";


