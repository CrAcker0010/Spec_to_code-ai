/**
 * API Forge — Discovery & Test Planning Types
 *
 * Defines unified structures for:
 * - API Discovery Modes (OpenAPI Import, URL Probe, Manual Config)
 * - Normalized API Inventory
 * - Dynamic Test Planning (readiness, fixtures, prerequisites)
 * - OWASP API Security Top 10 Opportunity Classification
 */

import type { HttpMethod, SanitizedResponsePreview } from "../tester/types";
import type {
  DiscoveredOperation,
  DiscoveredParameter,
  DiscoveredRequestBody,
  DiscoveredResponse,
  OpenApiSpecSummary,
} from "../contract/types";

export type DiscoveryMode = "openapi-import" | "openapi-url" | "manual";

export type AuthSchemeType = "none" | "bearer" | "apiKey" | "basic" | "oauth2" | "openIdConnect" | "custom";

export interface ManualParameterDefinition {
  name: string;
  in: "path" | "query" | "header" | "cookie";
  required: boolean;
  type?: "string" | "integer" | "number" | "boolean" | "array" | "object";
  description?: string;
  example?: unknown;
}

export interface ManualEndpointDefinition {
  id: string;
  path: string;
  method: HttpMethod;
  summary?: string;
  description?: string;
  parameters: ManualParameterDefinition[];
  requestBody?: {
    required?: boolean;
    contentType?: string;
    schema?: Record<string, unknown>;
    sampleBody?: unknown;
  };
  expectedStatus: number;
  expectedResponseSchema?: Record<string, unknown>;
  authRequired?: boolean;
  authType?: AuthSchemeType;
  tags?: string[];
}

export interface ApiInventoryItem extends DiscoveredOperation {
  authType?: AuthSchemeType;
  authSchemeNames?: string[];
  isManual?: boolean;
}

export interface ApiInventory {
  title: string;
  version: string;
  description?: string;
  mode: DiscoveryMode;
  discoveredAt: string;
  servers?: { url: string; description?: string }[];
  securitySchemes?: Record<string, unknown>;
  globalSecurity?: Array<Record<string, string[]>>;
  totalPaths: number;
  totalOperations: number;
  operations: ApiInventoryItem[];
}

export type TestReadiness =
  | "READY"
  | "NEEDS_FIXTURE"
  | "NEEDS_AUTH"
  | "NEEDS_POLICY"
  | "NEEDS_AUTHORIZATION_CONTEXT"
  | "REQUIRES_CONFIRMATION"
  | "UNSUPPORTED";

export type SecurityCategory =
  | "contract-validation"
  | "authentication-behavior"
  | "object-level-authorization"
  | "property-level-authorization"
  | "input-validation"
  | "resource-consumption"
  | "rate-limiting";

export interface PlannedTest {
  id: string;
  operationId: string;
  method: HttpMethod;
  path: string;
  name: string;
  description: string;
  category: "functional" | "contract" | "negative" | "security-opportunity";
  securityCategory?: SecurityCategory;
  owaspCategory?: string;
  readiness: TestReadiness;
  prerequisites: string[];
  estimatedRequests: number;
  mayModifyData: boolean;
  canExecuteSafely: boolean;
  fixture?: {
    pathParams?: Record<string, string | number>;
    queryParams?: Record<string, string | number | boolean>;
    headers?: Record<string, string>;
    body?: unknown;
    expectedStatus?: number;
    confirmedDestructive?: boolean;
  };
  expectedBehavior: string;

  // Generic Dynamic Planning Metadata (Requirement 3)
  domain?: string;
  checkType?: string;
  targetOperation?: string;
  inputLocation?: "path" | "query" | "header" | "body";
  inputSchemaPath?: string;
  requiredAuthContext?: string;
  requiredFixtures?: string[];
  executionSafety?: "SAFE" | "REQUIRES_CONFIRMATION" | "MUTATION_SAFEGUARDED";
  evidenceRequirements?: string;
  generationReason?: string;
  unavailabilityReason?: string;
}

export interface SecurityTestOpportunity {
  category: SecurityCategory;
  owaspCategory: string; // e.g. "API1:2023 - Broken Object Level Authorization"
  operationId: string;
  method: HttpMethod;
  path: string;
  title: string;
  description: string;
  relevance: string;
  prerequisites: string[];
  requiresDualIdentity?: boolean;
  sensitiveFieldsDetected?: string[];
  generationReason?: string;
}

export interface TestPlanSummary {
  ready: number;
  needsFixture: number;
  needsAuth: number;
  needsPolicy: number;
  needsAuthContext: number;
  requiresConfirmation: number;
  unsupported: number;
}

export interface TestPlan {
  apiTitle: string;
  apiVersion: string;
  generatedAt: string;
  totalOperations: number;
  totalTests: number;
  tests: PlannedTest[];
  summary: TestPlanSummary;
  securityOpportunities: SecurityTestOpportunity[];
}

export interface UrlDiscoveryProbe {
  path: string;
  status: number | null;
  error?: string;
  durationMs: number;
  found: boolean;
}

export interface UrlDiscoveryResult {
  success: boolean;
  baseUrl: string;
  discoveredUrl?: string;
  probes: UrlDiscoveryProbe[];
  rawSpec?: string;
  specSummary?: OpenApiSpecSummary;
  inventory?: ApiInventory;
  error?: string;
}
