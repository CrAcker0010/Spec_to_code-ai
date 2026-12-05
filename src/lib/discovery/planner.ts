/**
 * API Forge — Dynamic Test Planning & Security Classification Engine (STEP 7-9)
 *
 * Implements completely generic, schema-driven test generation and OWASP API Top 10 classification:
 * - Traverses discovered operations and schemas dynamically (NO hardcoded endpoint names)
 * - Generates positive contract tests, parameter validation, body validation, and negative edge cases
 * - Classifies security test opportunities across OWASP API Security Top 10 categories:
 *   - API1:2023: Broken Object Level Authorization (BOLA)
 *   - API2:2023: Broken Authentication
 *   - API3:2023: Broken Object Property Level Authorization (Mass Assignment)
 *   - API4:2023: Unrestricted Resource Consumption (Pagination & Payload Limits)
 *   - API8:2023: Security Misconfiguration (Deprecated endpoints, header exposures)
 * - Tracks explicit test readiness: READY, NEEDS_FIXTURE, NEEDS_AUTH, NEEDS_AUTHORIZATION_CONTEXT, REQUIRES_CONFIRMATION
 * - Distinguishes safe contract verification from future active vulnerability exploitation
 */

import type { HttpMethod } from "../tester/types";
import type {
  DiscoveredOperation,
  DiscoveredParameter,
  DiscoveredRequestBody,
} from "../contract/types";
import { generateSampleFromSchema } from "../contract/discovery";
import type {
  ApiInventory,
  ApiInventoryItem,
  PlannedTest,
  TestPlan,
  TestPlanSummary,
  SecurityTestOpportunity,
  TestReadiness,
  SecurityCategory,
} from "./types";

const SENSITIVE_PROPERTY_NAMES = [
  "password",
  "secret",
  "token",
  "apikey",
  "api_key",
  "role",
  "roles",
  "isadmin",
  "is_admin",
  "admin",
  "permission",
  "permissions",
  "privilege",
  "privileges",
  "verified",
  "balance",
  "credit",
  "status",
];

const PAGINATION_PARAM_NAMES = ["limit", "offset", "page", "per_page", "size", "count", "skip"];

/**
 * Checks if a parameter or property name indicates resource identity (e.g. id, userId, bookId).
 */
function isIdentityParameter(name: string): boolean {
  const lower = name.toLowerCase();
  return lower === "id" || lower.endsWith("_id") || lower.endsWith("id") || lower === "uuid";
}

/**
 * Inspects request body properties for sensitive or privilege-related fields.
 */
function extractSensitiveProperties(schema?: Record<string, unknown>): string[] {
  if (!schema || typeof schema !== "object") return [];
  const props = (schema["properties"] || {}) as Record<string, unknown>;
  const detected: string[] = [];

  for (const propName of Object.keys(props)) {
    const cleanName = propName.toLowerCase().replace(/[-_]/g, "");
    if (SENSITIVE_PROPERTY_NAMES.some((s) => cleanName.includes(s.replace(/[-_]/g, "")))) {
      detected.push(propName);
    }
  }

  return detected;
}

/**
 * Generates an invalid value for parameter type testing.
 */
function getInvalidValueForType(schema?: Record<string, unknown>): unknown {
  const type = schema?.type;
  if (type === "integer" || type === "number") {
    return "invalid_string_not_a_number";
  }
  if (type === "boolean") {
    return "not-a-boolean";
  }
  if (type === "array") {
    return "not-an-array";
  }
  return 12345; // number where string/object expected
}

/**
 * Main Test Plan Generator
 */
export function generateTestPlan(inventory: ApiInventory): TestPlan {
  const tests: PlannedTest[] = [];
  const opportunities: SecurityTestOpportunity[] = [];

  for (const op of inventory.operations) {
    const hasPathParams = op.parameters.some((p) => p.in === "path");
    const requiredPathParams = op.parameters.filter((p) => p.in === "path" && p.required);
    const hasSecurity = op.security && op.security.length > 0;
    const isDestructive = op.isDestructive;

    // Build base fixtures
    const pathParamsSample: Record<string, string | number> = {};
    for (const p of op.parameters.filter((p) => p.in === "path")) {
      pathParamsSample[p.name] = (p.example !== undefined ? p.example : `sample_${p.name}`) as string | number;
    }

    const queryParamsSample: Record<string, string | number | boolean> = {};
    for (const p of op.parameters.filter((p) => p.in === "query" && p.required)) {
      queryParamsSample[p.name] = (p.example !== undefined ? p.example : `sample_${p.name}`) as string | number | boolean;
    }

    const sampleBody = op.requestBody?.sampleBody;

    // ─────────────────────────────────────────────────────────────────────────────
    // 1. PRIMARY HAPPY PATH CONTRACT TEST
    // ─────────────────────────────────────────────────────────────────────────────
    let happyReadiness: TestReadiness = "READY";
    const prerequisites: string[] = [];

    if (hasSecurity) {
      happyReadiness = "NEEDS_AUTH";
      prerequisites.push("Valid authentication credentials (token / API key)");
    }

    if (hasPathParams) {
      if (happyReadiness === "READY") happyReadiness = "NEEDS_FIXTURE";
      prerequisites.push(`Valid resource identifier for {${requiredPathParams.map((p) => p.name).join(", ")}}`);
    }

    if (isDestructive) {
      happyReadiness = "REQUIRES_CONFIRMATION";
      prerequisites.push("Explicit confirmation for destructive operation (DELETE)");
    }

    const expectedSuccessStatus = Object.keys(op.responses)
      .map(Number)
      .filter((s) => s >= 200 && s < 300)[0] || (op.method === "POST" ? 201 : op.method === "DELETE" ? 204 : 200);

    tests.push({
      id: `plan-${op.operationId}-happy`,
      operationId: op.operationId,
      method: op.method,
      path: op.path,
      name: `${op.method} ${op.path} — Schema & Contract Conformance`,
      description: `Sends a valid documented request and verifies HTTP status ${expectedSuccessStatus}, Content-Type, headers, and full schema conformance.`,
      category: "contract",
      securityCategory: "contract-validation",
      readiness: happyReadiness,
      prerequisites,
      estimatedRequests: 1,
      mayModifyData: op.requiresStateChange,
      canExecuteSafely: !isDestructive,
      fixture: {
        pathParams: Object.keys(pathParamsSample).length > 0 ? pathParamsSample : undefined,
        queryParams: Object.keys(queryParamsSample).length > 0 ? queryParamsSample : undefined,
        body: sampleBody,
        expectedStatus: expectedSuccessStatus,
        confirmedDestructive: false,
      },
      expectedBehavior: `Returns HTTP ${expectedSuccessStatus} with response payload strictly conforming to the documented OpenAPI response schema.`,
      domain: "contract",
      checkType: "SCHEMA_CONFORMANCE",
      targetOperation: op.operationId,
      inputLocation: hasPathParams ? "path" : sampleBody ? "body" : "query",
      requiredAuthContext: hasSecurity ? op.authType || "bearer" : undefined,
      requiredFixtures: hasPathParams ? requiredPathParams.map((p) => p.name) : [],
      executionSafety: isDestructive ? "REQUIRES_CONFIRMATION" : op.requiresStateChange ? "MUTATION_SAFEGUARDED" : "SAFE",
      evidenceRequirements: `HTTP ${expectedSuccessStatus} with response payload strictly matching OpenAPI JSON schema`,
      generationReason: `Discovered active operation ${op.method} ${op.path} with declared response schema`,
      unavailabilityReason: happyReadiness !== "READY" ? prerequisites.join("; ") : undefined,
    });

    // ─────────────────────────────────────────────────────────────────────────────
    // 2. NEGATIVE TESTS: PARAMETER VALIDATION
    // ─────────────────────────────────────────────────────────────────────────────
    // Missing required query parameters
    const reqQueryParams = op.parameters.filter((p) => p.in === "query" && p.required);
    for (const qp of reqQueryParams) {
      tests.push({
        id: `plan-${op.operationId}-missing-query-${qp.name}`,
        operationId: op.operationId,
        method: op.method,
        path: op.path,
        name: `Negative: Missing Required Query Parameter '${qp.name}'`,
        description: `Sends request omitting required query parameter '${qp.name}' to confirm proper input validation.`,
        category: "negative",
        securityCategory: "input-validation",
        readiness: hasSecurity ? "NEEDS_AUTH" : hasPathParams ? "NEEDS_FIXTURE" : "READY",
        prerequisites: hasSecurity ? ["Valid authentication credentials"] : [],
        estimatedRequests: 1,
        mayModifyData: false,
        canExecuteSafely: true,
        fixture: {
          pathParams: Object.keys(pathParamsSample).length > 0 ? pathParamsSample : undefined,
          queryParams: {}, // explicitly omit required query param
          body: sampleBody,
          expectedStatus: 400,
        },
        expectedBehavior: "API rejects the request with HTTP 400 (Bad Request) or 422 (Unprocessable Entity).",
        domain: "contract",
        checkType: "REQUIRED_QUERY_PARAM_VALIDATION",
        targetOperation: op.operationId,
        inputLocation: "query",
        inputSchemaPath: `parameters.${qp.name}`,
        requiredAuthContext: hasSecurity ? op.authType || "bearer" : undefined,
        requiredFixtures: [],
        executionSafety: "SAFE",
        evidenceRequirements: "HTTP 400 or 422 response status code",
        generationReason: `Discovered required query parameter '${qp.name}' in OpenAPI operation schema`,
        unavailabilityReason: hasSecurity ? "Requires valid authentication credentials" : undefined,
      });
    }

    // Invalid path parameter type (e.g. string where integer ID expected)
    for (const pp of op.parameters.filter((p) => p.in === "path")) {
      const isNumeric = pp.schema?.type === "integer" || pp.schema?.type === "number";
      if (isNumeric) {
        tests.push({
          id: `plan-${op.operationId}-invalid-path-type-${pp.name}`,
          operationId: op.operationId,
          method: op.method,
          path: op.path,
          name: `Negative: Invalid Type for Path Parameter '{${pp.name}}'`,
          description: `Sends non-numeric string to numeric parameter '{${pp.name}}' to test input validation and route guarding.`,
          category: "negative",
          securityCategory: "input-validation",
          readiness: hasSecurity ? "NEEDS_AUTH" : "READY",
          prerequisites: hasSecurity ? ["Valid authentication credentials"] : [],
          estimatedRequests: 1,
          mayModifyData: false,
          canExecuteSafely: true,
          fixture: {
            pathParams: { ...pathParamsSample, [pp.name]: "invalid_string_id" },
            expectedStatus: 400,
          },
          expectedBehavior: "API rejects malformed path variable with HTTP 400 or 404 rather than internal error 500.",
          domain: "sec-input",
          checkType: "PATH_PARAM_TYPE_CONFUSION",
          targetOperation: op.operationId,
          inputLocation: "path",
          inputSchemaPath: `parameters.${pp.name}`,
          requiredAuthContext: hasSecurity ? op.authType || "bearer" : undefined,
          requiredFixtures: [],
          executionSafety: "SAFE",
          evidenceRequirements: "HTTP 400 or 404 response rather than HTTP 500",
          generationReason: `Discovered numeric path parameter '{${pp.name}}' in OpenAPI operation schema`,
          unavailabilityReason: hasSecurity ? "Requires valid authentication credentials" : undefined,
        });
      }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // 3. NEGATIVE TESTS: REQUEST BODY VALIDATION
    // ─────────────────────────────────────────────────────────────────────────────
    if (op.requestBody && ["POST", "PUT", "PATCH"].includes(op.method)) {
      const schema = op.requestBody.schema;
      const requiredFields = Array.isArray(schema?.required) ? (schema?.required as string[]) : [];

      // Test omitting required body fields
      if (requiredFields.length > 0) {
        const fieldToOmit = requiredFields[0];
        const strippedBody: Record<string, unknown> = typeof sampleBody === "object" && sampleBody !== null
          ? { ...(sampleBody as Record<string, unknown>) }
          : {};
        delete strippedBody[fieldToOmit];

        tests.push({
          id: `plan-${op.operationId}-missing-field-${fieldToOmit}`,
          operationId: op.operationId,
          method: op.method,
          path: op.path,
          name: `Negative: Omit Required Body Field '${fieldToOmit}'`,
          description: `Sends payload missing required property '${fieldToOmit}' to verify server-side schema enforcement.`,
          category: "negative",
          securityCategory: "input-validation",
          readiness: hasSecurity ? "NEEDS_AUTH" : hasPathParams ? "NEEDS_FIXTURE" : "READY",
          prerequisites: hasSecurity ? ["Valid authentication credentials"] : [],
          estimatedRequests: 1,
          mayModifyData: false,
          canExecuteSafely: true,
          fixture: {
            pathParams: Object.keys(pathParamsSample).length > 0 ? pathParamsSample : undefined,
            body: strippedBody,
            expectedStatus: 400,
          },
          expectedBehavior: "API returns HTTP 400/422 stating the required field is missing.",
          domain: "contract",
          checkType: "REQUIRED_BODY_FIELD_VALIDATION",
          targetOperation: op.operationId,
          inputLocation: "body",
          inputSchemaPath: `requestBody.properties.${fieldToOmit}`,
          requiredAuthContext: hasSecurity ? op.authType || "bearer" : undefined,
          requiredFixtures: hasPathParams ? requiredPathParams.map((p) => p.name) : [],
          executionSafety: "SAFE",
          evidenceRequirements: "HTTP 400 or 422 stating missing required property",
          generationReason: `Discovered required body field '${fieldToOmit}' in OpenAPI requestBody schema`,
          unavailabilityReason: hasSecurity ? "Requires valid authentication credentials" : undefined,
        });
      }

      // Test invalid data type in body
      const properties = (schema?.properties || {}) as Record<string, Record<string, unknown>>;
      const propNames = Object.keys(properties);
      if (propNames.length > 0) {
        const testProp = propNames[0];
        const badTypeBody: Record<string, unknown> = typeof sampleBody === "object" && sampleBody !== null
          ? { ...(sampleBody as Record<string, unknown>) }
          : {};
        badTypeBody[testProp] = getInvalidValueForType(properties[testProp]);

        tests.push({
          id: `plan-${op.operationId}-invalid-type-${testProp}`,
          operationId: op.operationId,
          method: op.method,
          path: op.path,
          name: `Negative: Invalid Type for Field '${testProp}'`,
          description: `Sends incompatible type for property '${testProp}' to verify rejection of invalid data types.`,
          category: "negative",
          securityCategory: "input-validation",
          readiness: hasSecurity ? "NEEDS_AUTH" : hasPathParams ? "NEEDS_FIXTURE" : "READY",
          prerequisites: hasSecurity ? ["Valid authentication credentials"] : [],
          estimatedRequests: 1,
          mayModifyData: false,
          canExecuteSafely: true,
          fixture: {
            pathParams: Object.keys(pathParamsSample).length > 0 ? pathParamsSample : undefined,
            body: badTypeBody,
            expectedStatus: 400,
          },
          expectedBehavior: "API rejects payload with HTTP 400/422 without unhandled exceptions.",
          domain: "sec-input",
          checkType: "BODY_PARAM_TYPE_CONFUSION",
          targetOperation: op.operationId,
          inputLocation: "body",
          inputSchemaPath: `requestBody.properties.${testProp}`,
          requiredAuthContext: hasSecurity ? op.authType || "bearer" : undefined,
          requiredFixtures: hasPathParams ? requiredPathParams.map((p) => p.name) : [],
          executionSafety: "SAFE",
          evidenceRequirements: "HTTP 400 or 422 rejecting invalid data type",
          generationReason: `Discovered typed body property '${testProp}' in OpenAPI requestBody schema`,
          unavailabilityReason: hasSecurity ? "Requires valid authentication credentials" : undefined,
        });
      }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // 4. SECURITY TEST OPPORTUNITY CLASSIFICATION (OWASP API TOP 10)
    // ─────────────────────────────────────────────────────────────────────────────

    // A. API1:2023 — Broken Object Level Authorization (BOLA)
    const identityParams = op.parameters.filter((p) => p.in === "path" && isIdentityParameter(p.name));
    if (identityParams.length > 0) {
      opportunities.push({
        category: "object-level-authorization",
        owaspCategory: "API1:2023 - Broken Object Level Authorization",
        operationId: op.operationId,
        method: op.method,
        path: op.path,
        title: `Candidate BOLA Check on {${identityParams.map((p) => p.name).join(", ")}}`,
        description: `Endpoint accesses resources using an identifier parameter in the path. In Phase 3C, this will be assessed for cross-tenant access control.`,
        relevance: `Direct object identifiers in routes require strict ownership checks so User A cannot access or modify User B's record.`,
        prerequisites: [
          "Requires TWO authorized test identities (User A and User B)",
          "Known ownership expectations for target resource",
          "Explicit authorization to test tenant boundaries",
        ],
        requiresDualIdentity: true,
        generationReason: `Route contains identity path parameter '{${identityParams.map((p) => p.name).join(", ")}}'`,
      });

      // Add a planned placeholder test
      tests.push({
        id: `plan-${op.operationId}-bola-candidate`,
        operationId: op.operationId,
        method: op.method,
        path: op.path,
        name: `Security Opportunity: Cross-User Resource Access (BOLA)`,
        description: `Candidate check to verify whether User A can access resource created by User B. (Requires dual credentials; deferred to active scanner).`,
        category: "security-opportunity",
        securityCategory: "object-level-authorization",
        owaspCategory: "API1:2023 - Broken Object Level Authorization",
        readiness: "NEEDS_AUTHORIZATION_CONTEXT",
        prerequisites: ["Requires two distinct user sessions/tokens", "Confirmed resource ownership"],
        estimatedRequests: 2,
        mayModifyData: op.requiresStateChange,
        canExecuteSafely: false,
        expectedBehavior: "Returns HTTP 403 Forbidden or 404 Not Found when User A attempts to access User B's resource.",
        domain: "sec-authz",
        checkType: "BOLA_IDOR",
        targetOperation: op.operationId,
        inputLocation: "path",
        inputSchemaPath: `parameters.${identityParams[0].name}`,
        requiredAuthContext: "Dual authorized identities (User A & User B)",
        requiredFixtures: identityParams.map((p) => p.name),
        executionSafety: op.requiresStateChange ? "MUTATION_SAFEGUARDED" : "SAFE",
        evidenceRequirements: "HTTP 403 Forbidden or 404 Not Found on cross-tenant request",
        generationReason: `Direct object identifier parameter '{${identityParams.map((p) => p.name).join(", ")}}' discovered in route`,
        unavailabilityReason: "Requires two distinct user sessions and confirmed resource ownership mappings",
      });
    }

    // B. API2:2023 — Broken Authentication
    if (hasSecurity) {
      opportunities.push({
        category: "authentication-behavior",
        owaspCategory: "API2:2023 - Broken Authentication",
        operationId: op.operationId,
        method: op.method,
        path: op.path,
        title: `Authentication Enforcement Assessment`,
        description: `Operation declares authentication requirements (${op.authType || "token"}). Candidate checks include missing token, malformed token, and expired signature rejection.`,
        relevance: `Ensures all endpoints protected by authentication schemes refuse unauthenticated access with 401 Unauthorized.`,
        prerequisites: ["Controlled invalid credentials fixture"],
        generationReason: `Operation specifies security scheme (${op.authType || "token"})`,
      });

      // Planned negative test: Missing Authentication
      tests.push({
        id: `plan-${op.operationId}-missing-auth`,
        operationId: op.operationId,
        method: op.method,
        path: op.path,
        name: `Security Check: Request Without Authentication Token`,
        description: `Sends request omitting Authorization header to confirm endpoint is properly guarded.`,
        category: "security-opportunity",
        securityCategory: "authentication-behavior",
        owaspCategory: "API2:2023 - Broken Authentication",
        readiness: hasPathParams ? "NEEDS_FIXTURE" : "READY",
        prerequisites: [],
        estimatedRequests: 1,
        mayModifyData: false,
        canExecuteSafely: true,
        fixture: {
          pathParams: Object.keys(pathParamsSample).length > 0 ? pathParamsSample : undefined,
          headers: {}, // explicitly omit auth headers
          body: sampleBody,
          expectedStatus: 401,
        },
        expectedBehavior: "API returns HTTP 401 Unauthorized rejecting unauthenticated requests.",
        domain: "sec-auth",
        checkType: "MISSING_CREDENTIALS",
        targetOperation: op.operationId,
        inputLocation: "header",
        inputSchemaPath: "security",
        requiredAuthContext: "None (intentionally omitted)",
        requiredFixtures: hasPathParams ? requiredPathParams.map((p) => p.name) : [],
        executionSafety: "SAFE",
        evidenceRequirements: "HTTP 401 Unauthorized response status code",
        generationReason: `Operation specifies security scheme (${op.authType || "token"})`,
        unavailabilityReason: hasPathParams ? "Requires valid path parameter fixtures before probing" : undefined,
      });
    }

    // C. API3:2023 — Broken Object Property Level Authorization (Mass Assignment)
    if (["POST", "PUT", "PATCH"].includes(op.method) && op.requestBody?.schema) {
      const sensitiveProps = extractSensitiveProperties(op.requestBody.schema);
      if (sensitiveProps.length > 0) {
        opportunities.push({
          category: "property-level-authorization",
          owaspCategory: "API3:2023 - Broken Object Property Level Authorization",
          operationId: op.operationId,
          method: op.method,
          path: op.path,
          title: `Candidate Mass Assignment Review on [${sensitiveProps.join(", ")}]`,
          description: `Request payload schema defines sensitive properties (${sensitiveProps.join(", ")}). Candidate check examines whether unauthorized clients can alter privileged fields.`,
          relevance: `Clients should not be able to elevate privileges, change user roles, or modify protected properties through mass assignment.`,
          prerequisites: ["Known normal user vs admin permissions"],
          sensitiveFieldsDetected: sensitiveProps,
        });
      }
    }

    // D. API4:2023 — Unrestricted Resource Consumption
    const paginationParams = op.parameters.filter(
      (p) => p.in === "query" && PAGINATION_PARAM_NAMES.includes(p.name.toLowerCase())
    );
    if (paginationParams.length > 0) {
      opportunities.push({
        category: "resource-consumption",
        owaspCategory: "API4:2023 - Unrestricted Resource Consumption",
        operationId: op.operationId,
        method: op.method,
        path: op.path,
        title: `Resource Consumption & Pagination Limit Assessment`,
        description: `Endpoint exposes pagination parameters (${paginationParams.map((p) => p.name).join(", ")}). Candidate test assesses whether extreme limit values (e.g. limit=1000000) are capped safely.`,
        relevance: `Unbounded page sizes can cause high memory usage or database strain.`,
        prerequisites: ["Controlled bounds testing policy"],
      });
    }

    // E. API8:2023 — Security Misconfiguration: Deprecated operation
    if (op.deprecated) {
      opportunities.push({
        category: "contract-validation",
        owaspCategory: "API8:2023 - Security Misconfiguration",
        operationId: op.operationId,
        method: op.method,
        path: op.path,
        title: `Deprecated Endpoint Still Exposed`,
        description: `Operation is flagged as deprecated in OpenAPI specification. Deprecated APIs may lack current security controls or patches.`,
        relevance: `Old API versions should be decommissioned or monitored for unauthorized legacy traffic.`,
        prerequisites: ["Review decommissioning schedule"],
      });
    }
  }

  // Calculate summary counts
  const summary: TestPlanSummary = {
    ready: 0,
    needsFixture: 0,
    needsAuth: 0,
    needsPolicy: 0,
    needsAuthContext: 0,
    requiresConfirmation: 0,
    unsupported: 0,
  };

  for (const t of tests) {
    if (t.readiness === "READY") summary.ready++;
    else if (t.readiness === "NEEDS_FIXTURE") summary.needsFixture++;
    else if (t.readiness === "NEEDS_AUTH") summary.needsAuth++;
    else if (t.readiness === "NEEDS_POLICY") summary.needsPolicy++;
    else if (t.readiness === "NEEDS_AUTHORIZATION_CONTEXT") summary.needsAuthContext++;
    else if (t.readiness === "REQUIRES_CONFIRMATION") summary.requiresConfirmation++;
    else if (t.readiness === "UNSUPPORTED") summary.unsupported++;
  }

  return {
    apiTitle: inventory.title,
    apiVersion: inventory.version,
    generatedAt: new Date().toISOString(),
    totalOperations: inventory.totalOperations,
    totalTests: tests.length,
    tests,
    summary,
    securityOpportunities: opportunities,
  };
}
