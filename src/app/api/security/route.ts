/**
 * POST /api/security
 *
 * Security Testing API Endpoint:
 * - action: "auth-test" (Phase 3C-A): Executes authentication vulnerability checks
 * - action: "authz-test" (Phase 3C-B): Executes authorization, BOLA/IDOR, BFLA & BOPLA checks
 *
 * SECURITY:
 * - Credentials arrive in the request body and are ONLY used in-memory server-side
 *   for HTTP requests to the declared baseUrl.
 * - Credentials are never persisted, logged, or returned in responses.
 * - All results use redacted response previews from the transport layer.
 * - SSRF protections and DNS pinning from Phase 3A transport apply to all requests.
 */

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { runAuthTestSuite } from "@/lib/security/auth-engine";
import { runAuthzTestSuite } from "@/lib/security/authz-engine";
import { runInputSecuritySuite } from "@/lib/security/input-engine";
import { runDisclosureSecuritySuite } from "@/lib/security/disclosure-engine";
import { runMisconfigurationScan } from "@/lib/security/misconfig-engine";
import { runResourceConsumptionScan, cancelResourceScan } from "@/lib/security/resource-engine";

const CredentialSchema = z.discriminatedUnion("scheme", [
  z.object({
    scheme: z.literal("bearer"),
    token: z.string().min(1, "Bearer token cannot be empty"),
  }),
  z.object({
    scheme: z.literal("apiKey"),
    location: z.enum(["header", "query"]),
    paramName: z.string().min(1, "API key parameter name is required"),
    value: z.string().min(1, "API key value cannot be empty"),
  }),
  z.object({
    scheme: z.literal("basic"),
    username: z.string().min(1, "Username cannot be empty"),
    password: z.string().min(1, "Password cannot be empty"),
  }),
  z.object({
    scheme: z.literal("cookie"),
    cookieName: z.string().min(1, "Cookie name is required"),
    cookieValue: z.string().min(1, "Cookie value cannot be empty"),
  }),
]);

const TestIdentitySchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  credential: CredentialSchema,
});

// Phase 3C-A: Authentication Target Schema
const AuthTestTargetSchema = z.object({
  operationId: z.string().min(1),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  path: z.string().min(1),
  pathParams: z.record(z.string(), z.union([z.string(), z.number()])).optional(),
  queryParams: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
  body: z.unknown().optional(),
});

const AuthTestRequestSchema = z.object({
  action: z.literal("auth-test"),
  baseUrl: z.string().trim().min(1, "Base URL is required"),
  targets: z.array(AuthTestTargetSchema).min(1, "At least one target endpoint is required").max(50),
  identity: TestIdentitySchema,
  tests: z.array(z.enum(["missing-credentials", "invalid-credentials"])).min(1),
  timeoutMs: z.number().int().min(100).max(15000).default(5000),
});

// Phase 3C-B: Authorization Targets Schema
const ResourceOwnershipSchema = z.object({
  id: z.string().min(1),
  resourceName: z.string().min(1),
  pathPattern: z.string().min(1),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  userA_ResourceId: z.union([z.string(), z.number()]),
  userB_ResourceId: z.union([z.string(), z.number()]),
  expectedPolicy: z.enum(["OWNER_ONLY", "PUBLIC_READ", "ROLE_RESTRICTED"]),
  sampleBody: z.unknown().optional(),
});

const FunctionLevelTargetSchema = z.object({
  id: z.string().min(1),
  operationId: z.string().min(1),
  name: z.string().min(1),
  path: z.string().min(1),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  requiredRole: z.string().min(1),
  pathParams: z.record(z.string(), z.union([z.string(), z.number()])).optional(),
  description: z.string().optional(),
  sampleBody: z.unknown().optional(),
});

const PropertyLevelTargetSchema = z.object({
  id: z.string().min(1),
  operationId: z.string().min(1),
  name: z.string().min(1),
  path: z.string().min(1),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  resourceId: z.union([z.string(), z.number()]).optional(),
  pathParams: z.record(z.string(), z.union([z.string(), z.number()])).optional(),
  protectedProperties: z.array(z.string()).min(1),
  tamperedPayload: z.record(z.string(), z.unknown()),
  verificationPath: z.string().optional(),
  confirmedMutationApproved: z.boolean(),
});

const AuthzTestRequestSchema = z.object({
  action: z.literal("authz-test"),
  baseUrl: z.string().trim().min(1, "Base URL is required"),
  identityA: TestIdentitySchema,
  identityB: TestIdentitySchema,
  adminIdentity: TestIdentitySchema.optional(),
  runBolaTests: z.boolean().default(true),
  runBflaTests: z.boolean().default(true),
  runBoplaTests: z.boolean().default(true),
  bolaTargets: z.array(ResourceOwnershipSchema).optional(),
  bflaTargets: z.array(FunctionLevelTargetSchema).optional(),
  boplaTargets: z.array(PropertyLevelTargetSchema).optional(),
  timeoutMs: z.number().int().min(100).max(15000).default(5000),
});

// Phase 3D-A/3D-B: Input Security Target Schema
const INPUT_CHECK_CATEGORIES = z.enum([
  "SQLI_INDICATOR",
  "NOSQLI_INDICATOR",
  "TYPE_CONFUSION",
  "SCHEMA_VALIDATION_BYPASS",
  "NESTED_OBJECT_HANDLING",
  "ARRAY_HANDLING",
  "BOUNDARY_VALIDATION",
  "ERROR_DISCLOSURE",
  "COMMAND_INJECTION_INDICATOR",
  "TEMPLATE_INJECTION_INDICATOR",
  "PATH_TRAVERSAL_INDICATOR",
  "HEADER_INJECTION_INDICATOR",
  "PARSER_CONFUSION",
]);

const DiscoveredInputFieldSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  location: z.enum(["query", "path", "body", "header"]),
  jsonPath: z.string().optional(),
  schemaType: z.enum(["string", "number", "integer", "boolean", "array", "object", "unknown"]),
  required: z.boolean(),
  format: z.string().optional(),
  enum: z.array(z.unknown()).optional(),
  minimum: z.number().optional(),
  maximum: z.number().optional(),
  minLength: z.number().optional(),
  maxLength: z.number().optional(),
  sampleValidValue: z.unknown(),
  origin: z.enum(["AUTO_GENERATED", "MANUAL", "DEMO_PRESET"]),
  applicableChecks: z.array(INPUT_CHECK_CATEGORIES),
});

const InputTargetEndpointSchema = z.object({
  operationId: z.string().min(1),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  path: z.string().min(1),
  pathParams: z.record(z.string(), z.union([z.string(), z.number()])).optional(),
  queryParams: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
  headers: z.record(z.string(), z.string()).optional(),
  body: z.unknown().optional(),
  inputs: z.array(DiscoveredInputFieldSchema),
  isPublic: z.boolean().optional(),
  confirmedMutationApproved: z.boolean().optional(),
  disposableFixturePath: z.string().optional(),
  disposableFixtureCanary: z.string().optional(),
});

const InputSecurityRequestSchema = z.object({
  action: z.literal("input-test"),
  baseUrl: z.string().trim().min(1, "Base URL is required"),
  identity: TestIdentitySchema.optional(),
  targets: z.array(InputTargetEndpointSchema).min(1, "At least one target endpoint is required"),
  enabledCategories: z.array(INPUT_CHECK_CATEGORIES).optional(),
  confirmedMutationApproved: z.boolean().optional(),
  timeoutMs: z.number().int().min(100).max(15000).default(5000),
  requestBudgetLimit: z.number().int().min(1).max(200).default(100),
});

// Phase 3E-A: Sensitive Data & Information Disclosure Schema
const SENSITIVE_DATA_CATEGORIES = z.enum([
  "PASSWORD_OR_HASH",
  "API_KEY",
  "ACCESS_TOKEN",
  "PRIVATE_KEY",
  "DATABASE_CONNECTION",
  "CLOUD_CREDENTIAL",
  "SESSION_IDENTIFIER",
  "PII_PERSONAL_DATA",
  "FINANCIAL_DATA",
  "INTERNAL_CONFIG",
  "EXCESSIVE_PROPERTY",
  "ERROR_DEBUG_DISCLOSURE",
]);

const DisclosureTargetEndpointSchema = z.object({
  operationId: z.string().min(1),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  path: z.string().min(1),
  pathParams: z.record(z.string(), z.union([z.string(), z.number()])).optional(),
  queryParams: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
  headers: z.record(z.string(), z.string()).optional(),
  body: z.unknown().optional(),
  isPublic: z.boolean().optional(),
  isAuthRoute: z.boolean().optional(),
  expectedVisibilityPolicy: z.record(z.string(), z.enum(["public", "restricted", "confidential", "internal"])).optional(),
});

const DisclosureScanRequestSchema = z.object({
  action: z.literal("disclosure-test"),
  baseUrl: z.string().trim().min(1, "Base URL is required"),
  targets: z.array(DisclosureTargetEndpointSchema).min(1, "At least one target endpoint is required"),
  primaryIdentity: TestIdentitySchema.optional(),
  secondaryIdentity: TestIdentitySchema.optional(),
  elevatedIdentity: TestIdentitySchema.optional(),
  includeUnauthenticated: z.boolean().optional(),
  enabledCategories: z.array(SENSITIVE_DATA_CATEGORIES).optional(),
  timeoutMs: z.number().int().min(100).max(15000).default(5000),
  maxResponseBytes: z.number().int().optional(),
  requestBudgetLimit: z.number().int().min(1).max(200).default(100),
});

// Phase 3E-B: Security Misconfiguration Schema
const MISCONFIG_DOMAINS = z.enum([
  "CORS_CONFIGURATION",
  "SECURITY_HEADERS",
  "COOKIE_SECURITY",
  "CACHE_CONTROL",
  "TRANSPORT_SECURITY",
  "CONFIGURATION_DISCLOSURE",
]);

const MisconfigTargetEndpointSchema = z.object({
  operationId: z.string().min(1),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  path: z.string().min(1),
  authRequired: z.boolean().optional(),
  sampleHeaders: z.record(z.string(), z.string()).optional(),
  queryParams: z.record(z.string(), z.string()).optional(),
  samplePayload: z.unknown().optional(),
});

const MisconfigTestRequestSchema = z.object({
  action: z.literal("misconfig-test"),
  baseUrl: z.string().trim().min(1, "Base URL is required"),
  targets: z.array(MisconfigTargetEndpointSchema).min(1, "At least one target endpoint is required"),
  enabledDomains: z.array(MISCONFIG_DOMAINS).optional(),
  environmentPolicy: z.object({
    isProduction: z.boolean().optional(),
    expectedAllowedOrigins: z.array(z.string()).optional(),
    requiresStrictCookies: z.boolean().optional(),
    requiresHttps: z.boolean().optional(),
    isPublicApi: z.boolean().optional(),
  }).optional(),
  authHeader: z.string().optional(),
  requestBudgetLimit: z.number().int().min(1).max(200).default(60),
  timeoutMs: z.number().int().min(100).max(15000).default(4000),
});

// Phase 3F: Unrestricted Resource Consumption Target & Policy Schemas
const ResourceTargetEndpointSchema = z.object({
  operationId: z.string().min(1),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  path: z.string().min(1),
  summary: z.string().optional(),
  description: z.string().optional(),
  authRequired: z.boolean().optional(),
  sampleHeaders: z.record(z.string(), z.string()).optional(),
  queryParams: z.record(z.string(), z.string()).optional(),
  samplePayload: z.unknown().optional(),
  requestSchema: z.record(z.string(), z.unknown()).optional(),
  responseSchema: z.record(z.string(), z.unknown()).optional(),
  paginationParams: z.array(z.any()).optional(),
  payloadConstraints: z.array(z.any()).optional(),
  expensiveMeta: z.any().optional(),
});

const ResourcePolicySchema = z.object({
  documentedQuotaPerMinute: z.number().int().min(1).optional(),
  documentedMaxPageSize: z.number().int().min(1).optional(),
  maxPayloadSizeBytes: z.number().int().min(1).optional(),
  allowExpensiveProbing: z.boolean().optional(),
  allowRepeatedProbing: z.boolean().optional(),
  latencyThresholdMs: z.number().int().min(500).max(30000).optional(),
  requestBudget: z.number().int().min(1).max(30).optional(),
  concurrencyLimit: z.number().int().min(1).max(2).optional(),
});

const ResourceTestRequestSchema = z.object({
  action: z.literal("resource-test"),
  baseUrl: z.string().trim().min(1, "Base URL is required"),
  endpoints: z.array(ResourceTargetEndpointSchema).min(1, "At least one target endpoint is required"),
  policy: ResourcePolicySchema.optional(),
  selectedCheckIds: z.array(z.string()).optional(),
  cancellationToken: z.string().optional(),
});

const ResourceCancelRequestSchema = z.object({
  action: z.literal("resource-cancel"),
  cancellationToken: z.string().min(1),
});

const CombinedSecurityRequestSchema = z.discriminatedUnion("action", [
  AuthTestRequestSchema,
  AuthzTestRequestSchema,
  InputSecurityRequestSchema,
  DisclosureScanRequestSchema,
  MisconfigTestRequestSchema,
  ResourceTestRequestSchema,
  ResourceCancelRequestSchema,
]);

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const validation = CombinedSecurityRequestSchema.safeParse(body);

    if (!validation.success) {
      return NextResponse.json(
        {
          success: false,
          error: "Invalid security test request payload.",
          details: validation.error.format(),
        },
        { status: 400 }
      );
    }

    const data = validation.data;

    // Action 1: Authentication Testing (Phase 3C-A)
    if (data.action === "auth-test") {
      const result = await runAuthTestSuite({
        baseUrl: data.baseUrl,
        targets: data.targets,
        identity: data.identity,
        tests: data.tests,
        timeoutMs: data.timeoutMs,
      });
      return NextResponse.json(result);
    }

    // Action 2: Authorization, BOLA, BFLA & BOPLA Testing (Phase 3C-B)
    if (data.action === "authz-test") {
      const result = await runAuthzTestSuite({
        baseUrl: data.baseUrl,
        identityA: data.identityA,
        identityB: data.identityB,
        adminIdentity: data.adminIdentity,
        runBolaTests: data.runBolaTests,
        runBflaTests: data.runBflaTests,
        runBoplaTests: data.runBoplaTests,
        bolaTargets: data.bolaTargets,
        bflaTargets: data.bflaTargets,
        boplaTargets: data.boplaTargets,
        timeoutMs: data.timeoutMs,
      });
      return NextResponse.json(result);
    }

    // Action 3: Injection & Input Validation Testing (Phase 3D-A)
    if (data.action === "input-test") {
      const result = await runInputSecuritySuite({
        baseUrl: data.baseUrl,
        identity: data.identity,
        targets: data.targets as any,
        enabledCategories: data.enabledCategories,
        confirmedMutationApproved: data.confirmedMutationApproved,
        timeoutMs: data.timeoutMs,
        requestBudgetLimit: data.requestBudgetLimit,
      });
      return NextResponse.json(result);
    }

    // Action 4: Sensitive Data & Information Disclosure Testing (Phase 3E-A)
    if (data.action === "disclosure-test") {
      const result = await runDisclosureSecuritySuite({
        baseUrl: data.baseUrl,
        targets: data.targets as any,
        primaryIdentity: data.primaryIdentity as any,
        secondaryIdentity: data.secondaryIdentity as any,
        elevatedIdentity: data.elevatedIdentity as any,
        includeUnauthenticated: data.includeUnauthenticated,
        enabledCategories: data.enabledCategories as any,
        timeoutMs: data.timeoutMs,
        maxResponseBytes: data.maxResponseBytes,
        requestBudgetLimit: data.requestBudgetLimit,
      });
      return NextResponse.json(result);
    }

    // Action 5: Security Misconfiguration Testing (Phase 3E-B)
    if (data.action === "misconfig-test") {
      const result = await runMisconfigurationScan({
        baseUrl: data.baseUrl,
        targets: data.targets as any,
        enabledDomains: data.enabledDomains as any,
        environmentPolicy: data.environmentPolicy,
        authHeader: data.authHeader,
        requestBudgetLimit: data.requestBudgetLimit,
        timeoutMs: data.timeoutMs,
      });
      return NextResponse.json(result);
    }

    // Action 6: Resource Consumption Testing (Phase 3F)
    if (data.action === "resource-test") {
      const result = await runResourceConsumptionScan({
        baseUrl: data.baseUrl,
        endpoints: data.endpoints as any,
        policy: data.policy,
        selectedCheckIds: data.selectedCheckIds,
        cancellationToken: data.cancellationToken,
      });
      return NextResponse.json(result);
    }

    if (data.action === "resource-cancel") {
      cancelResourceScan(data.cancellationToken);
      return NextResponse.json({ success: true, cancelled: true });
    }

    return NextResponse.json(
      { success: false, error: "Unsupported security action." },
      { status: 400 }
    );
  } catch (err) {
    console.error("Security testing API error:", err);
    return NextResponse.json(
      {
        success: false,
        error: err instanceof Error ? err.message : "Internal security testing error",
      },
      { status: 500 }
    );
  }
}
