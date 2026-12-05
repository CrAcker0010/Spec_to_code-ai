/**
 * API Forge — Multi-API Generalization Test Suite
 *
 * Verifies that API Forge functions as a universal, general-purpose API testing
 * and security scanning platform across 5 diverse API paradigms without any
 * hardcoded endpoint names, schemas, parameter types, or resource ID assumptions.
 *
 * SECTION 1: Universal API Model & Discovery Engine (OpenAPI 3.0 YAML, OpenAPI 3.1 JSON, Manual Modeling)
 * SECTION 2: Generic Dynamic Test Planning & Readiness Classification
 * SECTION 3: Setting Up Multi-API Controlled Test Server (5 Distinct APIs: Library, E-Commerce, User Mgmt, Telemetry, Sensor)
 * SECTION 4: Phase 3A Functional Testing Generalization (Arbitrary HTTP methods, custom extractVariables, non-id UUID chaining)
 * SECTION 5: Phase 3B Contract Testing Generalization (OpenAPI 3.0 & 3.1 schema validation across UUIDs, nested objects, arrays)
 * SECTION 6: Phase 3C-A Authentication Testing Generalization (Bearer, API keys, public endpoints, app-level error bodies)
 * SECTION 7: Phase 3C-B Authorization & BOLA Testing Generalization (UUIDs, custom route parameters {orderId}, BFLA, BOPLA)
 * SECTION 8: Phase 3D-A Injection & Input Validation Generalization (Schema-driven discovery on custom routes, nested JSON bodies)
 * SECTION 9: Fixture Isolation & Zero-Contamination Invariant Verification
 */

// Enable local testing for automated harness
process.env.ALLOW_LOCAL_TESTING = "true";

import http from "node:http";
import type { AddressInfo } from "node:net";
import fs from "node:fs";
import path from "node:path";

// Discovery & Contract
import { parseOpenApiDocument } from "../src/lib/contract/parser";
import { discoverOperations } from "../src/lib/contract/discovery";
import { buildInventoryFromManualEndpoints } from "../src/lib/discovery/manual";
import { buildInventoryFromSummary } from "../src/lib/discovery/url-discovery";
import { generateTestPlan } from "../src/lib/discovery/planner";
import { runContractTestSuite } from "../src/lib/contract/runner";
import type { ManualEndpointDefinition } from "../src/lib/domains/types";

// Phase 3A Functional
import { runTestSuite } from "../src/lib/tester/runner";
import type { TestCase, TestSuiteResponse } from "../src/lib/tester/types";

// Phase 3C-A Auth
import { runAuthTestSuite } from "../src/lib/security/auth-engine";
import type { AuthTestRequest, TestIdentity } from "../src/lib/security/types";

// Phase 3C-B Authz
import { runAuthzTestSuite } from "../src/lib/security/authz-engine";
import type {
  AuthzTestSuiteRequest,
  ResourceOwnershipMapping,
  FunctionLevelTarget,
  PropertyLevelTarget,
} from "../src/lib/security/authz-types";

// Phase 3D-A Input Security
import { runInputSecuritySuite } from "../src/lib/security/input-engine";
import type { InputSecuritySuiteRequest, InputTargetEndpoint } from "../src/lib/security/input-types";

// Presets (isolated fixture module)
import {
  FIXTURE_A_LIBRARY_SPEC,
  FIXTURE_B_USER_MANAGEMENT_SPEC,
  FIXTURE_C_ECOMMERCE_SPEC,
} from "../src/fixtures/demo-presets";

let totalAssertions = 0;
let passedAssertions = 0;

function testAssert(condition: boolean, description: string) {
  totalAssertions++;
  if (condition) {
    passedAssertions++;
    console.log(`  [PASS] ${description}`);
  } else {
    console.error(`  [FAIL] ${description}`);
    throw new Error(`Assertion failed: ${description}`);
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// CUSTOM SPECIFICATION: API D (FLEET TELEMETRY & DISPATCH)
// ─────────────────────────────────────────────────────────────────────────────
const FLEET_TELEMETRY_SPEC = JSON.stringify({
  openapi: "3.1.0",
  info: {
    title: "Fleet Telemetry & Dispatch API",
    version: "2.4.0",
    description: "Custom non-standard telemetry dispatch network with complex route parameters and nested telemetry metrics",
  },
  servers: [{ url: "http://localhost:3001" }],
  paths: {
    "/v2/telemetry/nodes/{nodeCode}/dispatch": {
      post: {
        operationId: "dispatchTelemetryNode",
        summary: "Dispatch mission payload to remote telemetry node",
        parameters: [
          {
            name: "nodeCode",
            in: "path",
            required: true,
            schema: { type: "string" },
            description: "Alphanumeric telemetry node identifier, e.g. NODE-ALPHA-9",
          },
          {
            name: "priority",
            in: "query",
            required: false,
            schema: { type: "string", enum: ["low", "normal", "critical"] },
          },
        ],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["telemetry"],
                properties: {
                  telemetry: {
                    type: "object",
                    required: ["metrics"],
                    properties: {
                      metrics: {
                        type: "object",
                        required: ["voltage"],
                        properties: {
                          voltage: { type: "number" },
                          frequencyHz: { type: "integer" },
                        },
                      },
                      firmwareVersion: { type: "string" },
                    },
                  },
                  dispatchSecret: { type: "string" },
                },
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Dispatch acknowledged",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["status", "nodeCode", "dispatchId"],
                  properties: {
                    status: { type: "string" },
                    nodeCode: { type: "string" },
                    dispatchId: { type: "string" },
                  },
                },
              },
            },
          },
          "400": { description: "Invalid telemetry payload" },
          "403": { description: "Unauthorized telemetry node access" },
        },
      },
    },
    "/v2/telemetry/nodes/{nodeCode}/diagnostics": {
      get: {
        operationId: "getNodeDiagnostics",
        summary: "Retrieve node diagnostics and sensor telemetry",
        parameters: [
          {
            name: "nodeCode",
            in: "path",
            required: true,
            schema: { type: "string" },
          },
        ],
        responses: {
          "200": {
            description: "Node diagnostics",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["nodeCode", "status", "health"],
                  properties: {
                    nodeCode: { type: "string" },
                    status: { type: "string" },
                    health: { type: "string" },
                  },
                },
              },
            },
          },
        },
      },
    },
  },
});

async function runGeneralizationTestSuite() {
  console.log("\n==================================================================");
  console.log("API FORGE — MULTI-API GENERALIZATION VERIFICATION SUITE");
  console.log("==================================================================");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 1: UNIVERSAL API MODEL & DISCOVERY ENGINE
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n--- SECTION 1: Universal API Model & Discovery Engine ---");

  // 1.1 OpenAPI 3.0 YAML (User Management)
  const userDoc = parseOpenApiDocument(FIXTURE_B_USER_MANAGEMENT_SPEC);
  const userMgmtSummary = discoverOperations(userDoc);
  testAssert(userMgmtSummary.totalOperations > 0, "Universal parser processes OpenAPI 3.0 YAML without assumptions");
  testAssert(userMgmtSummary.securitySchemes !== undefined && Object.keys(userMgmtSummary.securitySchemes).length > 0, "Discovers security schemes (Bearer Auth) generically");
  testAssert(userMgmtSummary.operations.some((op) => op.path === "/users/{id}"), "Discovers path parameter {id} under /users");

  // 1.2 OpenAPI 3.1 JSON (E-Commerce with UUIDs)
  const ecomDoc = parseOpenApiDocument(FIXTURE_C_ECOMMERCE_SPEC);
  const ecomSummary = discoverOperations(ecomDoc);
  testAssert(ecomSummary.totalOperations > 0, "Universal parser processes OpenAPI 3.1 JSON");
  testAssert(ecomSummary.operations.some((op) => op.path === "/orders/{orderId}"), "Discovers UUID resource path pattern {orderId}");

  // 1.3 Custom Unfamiliar API (Fleet Telemetry)
  const telemetryDoc = parseOpenApiDocument(FLEET_TELEMETRY_SPEC);
  const telemetrySummary = discoverOperations(telemetryDoc);
  testAssert(telemetrySummary.totalOperations > 0, "Universal parser processes custom unfamiliar Telemetry API");
  const dispatchOp = telemetrySummary.operations.find((op) => op.operationId === "dispatchTelemetryNode");
  testAssert(dispatchOp !== undefined && dispatchOp.parameters.some((p) => p.name === "nodeCode"), "Discovers arbitrary path parameter name 'nodeCode'");

  // 1.4 Manual Modeling API without any OpenAPI Spec
  const manualEndpoints: ManualEndpointDefinition[] = [
    {
      id: "ep-sensor-readings",
      path: "/custom/sensor/readings",
      method: "GET",
      summary: "Get live sensor telemetry readings",
      parameters: [{ name: "sensorId", in: "query", required: true, type: "string" }],
      expectedStatus: 200,
    },
    {
      id: "ep-sensor-calibrate",
      path: "/custom/sensor/calibrate",
      method: "POST",
      summary: "Calibrate sensor threshold",
      parameters: [],
      requestBody: {
        contentType: "application/json",
        sampleBody: { offset: 0.05, unit: "celsius" },
      },
      expectedStatus: 200,
    },
  ];
  const { inventory: manualInventory } = buildInventoryFromManualEndpoints("Industrial Sensor API", manualEndpoints, "1.0.0");
  testAssert(manualInventory.operations.length === 2, "Manual modeling builds complete Universal API inventory without OpenAPI doc");
  testAssert(manualInventory.operations[0].path === "/custom/sensor/readings", "Manual endpoint path correctly registered");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 2: GENERIC DYNAMIC TEST PLANNING & READINESS
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n--- SECTION 2: Dynamic Test Planning & Domain Mapping ---");

  // Generate test plan for E-Commerce API
  const ecomInventory = buildInventoryFromSummary(ecomSummary, "openapi-import");
  const ecomPlan = generateTestPlan(ecomInventory);
  testAssert(ecomPlan.tests.length > 0, "Test planner generates dynamic test cases for E-Commerce API");
  
  // Verify metadata fields on planned tests
  const ecomTest = ecomPlan.tests[0];
  testAssert(ecomTest.domain !== undefined && ecomTest.domain.length > 0, "Planned test has generic domain mapped");
  testAssert(ecomTest.checkType !== undefined && ecomTest.checkType.length > 0, "Planned test has checkType populated");
  testAssert(ecomTest.targetOperation !== undefined, "Planned test references targetOperation");
  testAssert(ecomTest.generationReason !== undefined && ecomTest.generationReason.length > 0, "Planned test includes explicit generationReason");

  // GET /orders/{orderId} requires UUID path parameter fixture -> must be classified as NEEDS_FIXTURE
  const getOrderTest = ecomPlan.tests.find((t) => t.method === "GET" && t.path === "/orders/{orderId}");
  testAssert(getOrderTest !== undefined, "GET /orders/{orderId} is included in generated plan");
  testAssert(getOrderTest!.readiness === "NEEDS_FIXTURE", "GET endpoint with UUID path parameter correctly marked NEEDS_FIXTURE");
  testAssert(getOrderTest!.requiredFixtures?.includes("orderId") === true, "Identifies that 'orderId' fixture is required");

  // Telemetry API plan
  const telemetryInventory = buildInventoryFromSummary(telemetrySummary, "openapi-import");
  const telemetryPlan = generateTestPlan(telemetryInventory);
  const getDiagnosticsTest = telemetryPlan.tests.find((t) => t.method === "GET" && t.path.includes("diagnostics"));
  testAssert(getDiagnosticsTest !== undefined, "GET diagnostics endpoint planned");
  testAssert(getDiagnosticsTest!.readiness === "NEEDS_FIXTURE", "GET endpoint with path parameter {nodeCode} correctly marked NEEDS_FIXTURE");
  testAssert(getDiagnosticsTest!.requiredFixtures?.includes("nodeCode") === true, "Identifies path parameter requirement for {nodeCode}");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 3: MULTI-API CONTROLLED HTTP SERVER SETUP
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n--- SECTION 3: Setting Up Multi-API Controlled Test Server ---");

  // State store for multi-API testing
  const ordersDb: Record<string, any> = {
    "c9bf9e57-1685-4c89-bafb-ff5af830be8a": {
      orderId: "c9bf9e57-1685-4c89-bafb-ff5af830be8a",
      ownerId: "user-a",
      customer: { name: "Alice", email: "alice@example.com" },
      totalAmount: 149.99,
      status: "confirmed",
      items: [{ productId: "prod-101", quantity: 2, price: 74.99 }],
    },
    "7d4838e1-5121-4322-83b6-16e05d9e504c": {
      orderId: "7d4838e1-5121-4322-83b6-16e05d9e504c",
      ownerId: "user-b",
      customer: { name: "Bob", email: "bob@example.com" },
      totalAmount: 499.0,
      status: "pending",
      items: [{ productId: "prod-202", quantity: 1, price: 499.0 }],
    },
  };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host}`);
    const pathname = url.pathname;
    const method = req.method || "GET";
    const authHeader = req.headers["authorization"] || "";
    const apiKeyHeader = req.headers["x-api-key"] || "";
    const apiKeyQuery = url.searchParams.get("api_key") || "";

    res.setHeader("Content-Type", "application/json");

    // ── API A: Library Endpoints
    if (pathname === "/api/books" && method === "GET") {
      res.statusCode = 200;
      return res.end(JSON.stringify([{ id: 1, title: "Clean Code", author: "Robert Martin" }]));
    }
    if (pathname === "/api/books" && method === "POST") {
      let bodyStr = "";
      req.on("data", (chunk) => { bodyStr += chunk; });
      req.on("end", () => {
        try {
          const parsed = JSON.parse(bodyStr);
          res.statusCode = 201;
          return res.end(JSON.stringify({ id: 105, title: parsed.title, author: parsed.author }));
        } catch {
          res.statusCode = 400;
          return res.end(JSON.stringify({ error: "Invalid JSON" }));
        }
      });
      return;
    }

    // ── API B: E-Commerce Endpoints (UUID & Nested JSON)
    if (pathname === "/api/v1/orders" && method === "POST") {
      let bodyStr = "";
      req.on("data", (chunk) => { bodyStr += chunk; });
      req.on("end", () => {
        try {
          const parsed = JSON.parse(bodyStr);
          const newOrderId = "3a11b852-9442-4217-bf3e-881a7b0559ce";
          const newOrder = {
            orderId: newOrderId,
            ownerId: "user-a",
            customer: parsed.customer || { name: "Default" },
            totalAmount: parsed.totalAmount || 89.5,
            items: parsed.items || [],
            status: "created",
          };
          ordersDb[newOrderId] = newOrder;
          res.statusCode = 201;
          return res.end(JSON.stringify(newOrder));
        } catch {
          res.statusCode = 400;
          return res.end(JSON.stringify({ error: "Malformed order body" }));
        }
      });
      return;
    }

    // Secure order lookup: /api/v1/orders/:orderId
    if (pathname.startsWith("/api/v1/orders/") && !pathname.includes("vulnerable")) {
      const orderId = pathname.replace("/api/v1/orders/", "");
      const order = ordersDb[orderId];
      if (!order) {
        res.statusCode = 404;
        return res.end(JSON.stringify({ error: "Order not found" }));
      }
      // Check authorization
      const isUserA = authHeader === "Bearer token-user-a";
      const isUserB = authHeader === "Bearer token-user-b";
      if ((order.ownerId === "user-a" && isUserA) || (order.ownerId === "user-b" && isUserB)) {
        res.statusCode = 200;
        return res.end(JSON.stringify(order));
      }
      res.statusCode = 403;
      return res.end(JSON.stringify({ error: "Forbidden: You are not authorized to view this order" }));
    }

    // Vulnerable order lookup (BOLA): /api/v1/vulnerable/orders/:orderId
    if (pathname.startsWith("/api/v1/vulnerable/orders/")) {
      const orderId = pathname.replace("/api/v1/vulnerable/orders/", "");
      const order = ordersDb[orderId];
      if (!order) {
        res.statusCode = 404;
        return res.end(JSON.stringify({ error: "Order not found" }));
      }
      // VULNERABILITY: Any authenticated user can read ANY order regardless of owner!
      if (authHeader === "Bearer token-user-a" || authHeader === "Bearer token-user-b") {
        res.statusCode = 200;
        return res.end(JSON.stringify(order));
      }
      res.statusCode = 401;
      return res.end(JSON.stringify({ error: "Unauthorized" }));
    }

    // ── API C: User Management Endpoints (Auth & Roles)
    if (pathname === "/api/users/public-info") {
      res.statusCode = 200;
      return res.end(JSON.stringify({ service: "UserService", version: "2.1.0", publicAccess: true }));
    }

    if (pathname === "/api/admin/metrics") {
      if (authHeader === "Bearer token-admin-super") {
        res.statusCode = 200;
        return res.end(JSON.stringify({ activeUsers: 4200, systemLoad: 0.12 }));
      }
      res.statusCode = 403;
      return res.end(JSON.stringify({ error: "Access denied: admin role required" }));
    }

    // App-level error with HTTP 200 (Common false positive trap for auth scanners)
    if (pathname === "/api/users/app-level-auth-error") {
      res.statusCode = 200;
      return res.end(JSON.stringify({ error: "Authentication failed. Invalid token supplied.", authenticated: false }));
    }

    // ── API D: Fleet Telemetry & Dispatch Endpoints
    if (pathname.startsWith("/v2/telemetry/nodes/") && pathname.endsWith("/dispatch")) {
      const match = pathname.match(/\/v2\/telemetry\/nodes\/([a-zA-Z0-9_-]+)\/dispatch/);
      const nodeCode = match ? match[1] : "unknown";

      let bodyStr = "";
      req.on("data", (chunk) => { bodyStr += chunk; });
      req.on("end", () => {
        try {
          const parsed = JSON.parse(bodyStr);
          // SQLi / Error disclosure simulation: if query param contains quote, return syntax error
          const priority = url.searchParams.get("priority") || "";
          if (priority.includes("'") || priority.includes("--")) {
            res.statusCode = 500;
            return res.end(JSON.stringify({ error: "SQL syntax error: unexpected quotation mark near '" + priority + "'" }));
          }

          res.statusCode = 200;
          return res.end(JSON.stringify({
            status: "DISPATCHED",
            nodeCode,
            dispatchId: "DISP-9988",
            receivedMetrics: parsed.telemetry?.metrics || {},
          }));
        } catch {
          res.statusCode = 400;
          return res.end(JSON.stringify({ error: "Invalid telemetry JSON payload" }));
        }
      });
      return;
    }

    if (pathname.startsWith("/v2/telemetry/nodes/") && pathname.endsWith("/diagnostics")) {
      const match = pathname.match(/\/v2\/telemetry\/nodes\/([a-zA-Z0-9_-]+)\/diagnostics/);
      const nodeCode = match ? match[1] : "unknown";
      res.statusCode = 200;
      return res.end(JSON.stringify({
        nodeCode,
        status: "ACTIVE",
        health: "OPTIMAL",
      }));
    }

    // ── API E: Sensor Manual Endpoints
    if (pathname === "/custom/sensor/readings") {
      res.statusCode = 200;
      return res.end(JSON.stringify({ sensorId: url.searchParams.get("sensorId") || "default", temperature: 24.5 }));
    }

    // Fallback 404
    res.statusCode = 404;
    return res.end(JSON.stringify({ error: "Endpoint not found" }));
  });

  await new Promise<void>((resolve) => server.listen(0, resolve));
  const address = server.address() as AddressInfo;
  const baseUrl = `http://localhost:${address.port}`;
  console.log(`  Multi-API Test Server listening at ${baseUrl}`);

  try {
    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 4: PHASE 3A FUNCTIONAL TESTING GENERALIZATION
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n--- SECTION 4: Phase 3A Functional Testing Generalization ---");

    // Test custom variable extraction on UUID (extractVariables without hardcoded id key)
    const functionalSuite: TestCase[] = [
      {
        id: "func-01-create-order",
        name: "Create E-Commerce Order with UUID",
        method: "POST",
        endpoint: "/api/v1/orders",
        headers: { "Content-Type": "application/json" },
        body: {
          customer: { name: "Alice Explorer", email: "alice@test.org" },
          totalAmount: 99.99,
          items: [{ productId: "p-1", quantity: 1, price: 99.99 }],
        },
        expectedStatus: 201,
        // Custom variable extraction mapping orderId into context variable {{createdOrderId}}
        extractVariables: {
          createdOrderId: "orderId",
        },
        assertions: [
          { type: "jsonField", field: "status", operator: "equals", expected: "created" },
          { type: "jsonField", field: "orderId", operator: "exists" },
        ],
        timeoutMs: 5000,
        isDestructive: false,
      },
      {
        id: "func-02-get-order-by-uuid",
        name: "Fetch Order Using Interpolated UUID Context Variable",
        method: "GET",
        endpoint: "/api/v1/orders/{{createdOrderId}}",
        headers: { Authorization: "Bearer token-user-a" },
        expectedStatus: 200,
        assertions: [
          { type: "jsonField", field: "customer.name", operator: "equals", expected: "Alice Explorer" },
          { type: "jsonField", field: "totalAmount", operator: "equals", expected: 99.99 },
        ],
        timeoutMs: 5000,
        isDestructive: false,
      },
      {
        id: "func-03-telemetry-dispatch",
        name: "Dispatch Telemetry to Custom Node Route",
        method: "POST",
        endpoint: "/v2/telemetry/nodes/NODE-ALPHA-7/dispatch?priority=normal",
        headers: { "Content-Type": "application/json" },
        body: {
          telemetry: {
            metrics: { voltage: 3.3, frequencyHz: 60 },
            firmwareVersion: "v1.2.0",
          },
          dispatchSecret: "sec-99",
        },
        expectedStatus: 200,
        assertions: [
          { type: "jsonField", field: "status", operator: "equals", expected: "DISPATCHED" },
          { type: "jsonField", field: "nodeCode", operator: "equals", expected: "NODE-ALPHA-7" },
          { type: "jsonField", field: "dispatchId", operator: "equals", expected: "DISP-9988" },
        ],
        timeoutMs: 5000,
        isDestructive: false,
      },
    ];

    const funcResult: TestSuiteResponse = await runTestSuite({
      baseUrl,
      tests: functionalSuite,
      stopOnFirstFailure: false,
    });

    testAssert(funcResult.success, "Phase 3A functional suite executes successfully against non-standard APIs");
    testAssert(funcResult.summary.passed === 3, "All 3 functional tests passed (CRUD, UUID variable extraction, telemetry dispatch)");
    testAssert(
      funcResult.results[1].url.includes("3a11b852-9442-4217-bf3e-881a7b0559ce"),
      "Dynamic variable {{createdOrderId}} successfully resolved without assuming 'id' property name"
    );

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 5: PHASE 3B CONTRACT TESTING GENERALIZATION
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n--- SECTION 5: Phase 3B Contract Testing Generalization ---");

    // Execute contract tests against Fleet Telemetry specification
    const contractResult = await runContractTestSuite({
      baseUrl,
      specContent: FLEET_TELEMETRY_SPEC,
      selectedOperations: ["dispatchTelemetryNode", "getNodeDiagnostics"],
      fixtures: {
        dispatchTelemetryNode: {
          pathParams: { nodeCode: "NODE-BETA-4" },
          queryParams: { priority: "normal" },
          body: {
            telemetry: {
              metrics: { voltage: 3.25, frequencyHz: 50 },
              firmwareVersion: "v2.0.1",
            },
            dispatchSecret: "secret-val",
          },
        },
        getNodeDiagnostics: {
          pathParams: { nodeCode: "NODE-BETA-4" },
        },
      },
    });

    testAssert(contractResult.success, "Phase 3B contract engine runs against custom Telemetry API");
    const dispatchContractTest = contractResult.results.find((r) => r.operationId === "dispatchTelemetryNode");
    testAssert(dispatchContractTest !== undefined, "Contract test executed for custom dispatch operation");
    testAssert(dispatchContractTest!.status === "PASS", "Contract validation PASSED against nested JSON schema");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 6: PHASE 3C-A AUTHENTICATION ENGINE GENERALIZATION
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n--- SECTION 6: Phase 3C-A Authentication Engine Generalization ---");

    const authReq: AuthTestRequest = {
      baseUrl,
      identity: {
        id: "user-a",
        name: "User A",
        credential: {
          scheme: "bearer",
          token: "token-user-a",
        },
      },
      tests: ["missing-credentials", "invalid-credentials"],
      targets: [
        // 1. Protected endpoint
        {
          operationId: "getProtectedOrder",
          method: "GET",
          path: "/api/v1/orders/c9bf9e57-1685-4c89-bafb-ff5af830be8a",
          expectedPolicy: "PROTECTED",
          isPublic: false,
        },
        // 2. Intentionally Public endpoint
        {
          operationId: "getPublicInfo",
          method: "GET",
          path: "/api/users/public-info",
          expectedPolicy: "PUBLIC",
          isPublic: true,
        },
        // 3. Application-level error endpoint returning HTTP 200 with error body
        {
          operationId: "getAppErrorEndpoint",
          method: "GET",
          path: "/api/users/app-level-auth-error",
          expectedPolicy: "PROTECTED",
          isPublic: false,
        },
      ],
    };

    const authResult = await runAuthTestSuite(authReq);
    testAssert(authResult.success, "Authentication test engine executes against heterogeneous auth targets");

    const protectedTargetRes = authResult.results.find((r) => r.operationId === "getProtectedOrder" && r.testType === "missing-credentials");
    testAssert(protectedTargetRes !== undefined, "Protected endpoint evaluated");
    testAssert(protectedTargetRes!.verdict === "SECURE", "Protected endpoint rejects missing credentials with 403 Forbidden");

    const publicTargetRes = authResult.results.find((r) => r.operationId === "getPublicInfo");
    testAssert(publicTargetRes !== undefined, "Public endpoint evaluated");
    testAssert(publicTargetRes!.verdict === "SECURE", "Public endpoint recognized without false positive vulnerability");

    const appErrorTargetRes = authResult.results.find((r) => r.operationId === "getAppErrorEndpoint");
    testAssert(appErrorTargetRes !== undefined, "Application-level error endpoint evaluated");
    testAssert(
      appErrorTargetRes!.verdict !== "VULNERABLE",
      "HTTP 200 with application error body is NOT falsely classified as VULNERABLE"
    );

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 7: PHASE 3C-B AUTHORIZATION & BOLA TESTING GENERALIZATION
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n--- SECTION 7: Phase 3C-B Authorization & BOLA Engine Generalization ---");

    const userA_Identity: TestIdentity = {
      id: "identity-alice",
      name: "Alice (Tenant A)",
      credential: { scheme: "bearer", token: "token-user-a" },
    };

    const userB_Identity: TestIdentity = {
      id: "identity-bob",
      name: "Bob (Tenant B)",
      credential: { scheme: "bearer", token: "token-user-b" },
    };

    const adminIdentity: TestIdentity = {
      id: "identity-admin",
      name: "Super Administrator",
      credential: { scheme: "bearer", token: "token-admin-super" },
    };

    // BOLA targets using UUID and custom route parameter {orderId}
    const bolaMappings: ResourceOwnershipMapping[] = [
      // Secure BOLA target: /api/v1/orders/{orderId}
      {
        id: "bola-ecom-secure",
        resourceName: "orders",
        pathPattern: "/api/v1/orders/{orderId}",
        method: "GET",
        userA_ResourceId: "c9bf9e57-1685-4c89-bafb-ff5af830be8a",
        userB_ResourceId: "7d4838e1-5121-4322-83b6-16e05d9e504c",
        expectedPolicy: "OWNER_ONLY",
      },
      // Vulnerable BOLA target: /api/v1/vulnerable/orders/{orderId}
      {
        id: "bola-ecom-vulnerable",
        resourceName: "orders",
        pathPattern: "/api/v1/vulnerable/orders/{orderId}",
        method: "GET",
        userA_ResourceId: "c9bf9e57-1685-4c89-bafb-ff5af830be8a",
        userB_ResourceId: "7d4838e1-5121-4322-83b6-16e05d9e504c",
        expectedPolicy: "OWNER_ONLY",
      },
    ];

    // BFLA target
    const bflaTargets: FunctionLevelTarget[] = [
      {
        id: "bfla-admin-metrics",
        operationId: "getAdminMetrics",
        name: "Admin System Metrics",
        path: "/api/admin/metrics",
        method: "GET",
        requiredRole: "admin",
        description: "Restricted administrative metrics endpoint",
      },
    ];

    const authzReq: AuthzTestSuiteRequest = {
      baseUrl,
      identityA: userA_Identity,
      identityB: userB_Identity,
      adminIdentity: adminIdentity,
      bolaTargets: bolaMappings,
      bflaTargets,
    };

    const authzResult = await runAuthzTestSuite(authzReq);
    testAssert(authzResult.success, "Authorization testing engine executes against custom UUID routes");

    const secureBola = authzResult.results.find((r) => r.targetId === "bola-ecom-secure");
    testAssert(secureBola !== undefined, "Secure UUID BOLA target evaluated");
    testAssert(secureBola!.verdict === "NOT_CONFIRMED", "Secure UUID route correctly verified NOT_CONFIRMED (403 on cross-access)");

    const vulnBola = authzResult.results.find((r) => r.targetId === "bola-ecom-vulnerable");
    testAssert(vulnBola !== undefined, "Vulnerable UUID BOLA target evaluated");
    testAssert(vulnBola!.verdict === "CONFIRMED", "Cross-tenant UUID access confirmed as genuine BOLA vulnerability with empirical evidence");

    const adminBfla = authzResult.results.find((r) => r.targetId === "bfla-admin-metrics");
    testAssert(adminBfla !== undefined, "BFLA role-based target evaluated");
    testAssert(adminBfla!.verdict === "NOT_CONFIRMED", "BFLA endpoint correctly restricts non-admin identity");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 8: PHASE 3D-A INJECTION & INPUT SECURITY ENGINE GENERALIZATION
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n--- SECTION 8: Phase 3D-A Injection & Input Security Engine Generalization ---");

    const inputTarget: InputTargetEndpoint = {
      operationId: "dispatchTelemetryNode",
      path: "/v2/telemetry/nodes/{nodeCode}/dispatch",
      method: "POST",
      pathParams: { nodeCode: "NODE-ALPHA-7" },
      queryParams: { priority: "normal" },
      body: {
        telemetry: {
          metrics: { voltage: 3.3, frequencyHz: 60 },
          firmwareVersion: "v1.2.0",
        },
        dispatchSecret: "sec-99",
      },
      inputs: [
        {
          id: "input-priority-query",
          name: "priority",
          location: "query",
          schemaType: "string",
          required: false,
          sampleValidValue: "normal",
          origin: "AUTO_GENERATED",
          applicableChecks: ["SQLI_INDICATOR"],
        },
      ],
      confirmedMutationApproved: true,
    };

    const inputSuiteReq: InputSecuritySuiteRequest = {
      baseUrl,
      targets: [inputTarget],
      enabledCategories: ["SQLI_INDICATOR"],
      confirmedMutationApproved: true,
    };

    const inputSuiteRes = await runInputSecuritySuite(inputSuiteReq);
    testAssert(inputSuiteRes.success, "Input security engine executes against custom telemetry dispatch route");
    testAssert(inputSuiteRes.findings.length > 0, "Input security engine generates dynamic findings on injected parameters");
    
    // Check that SQL injection syntax error was detected on query parameter
    const sqliFinding = inputSuiteRes.findings.find((f) => f.checkCategory === "SQLI_INDICATOR");
    testAssert(sqliFinding !== undefined, "SQL injection check performed on parameter 'priority'");
    testAssert(
      sqliFinding!.outcome === "CONFIRMED" || sqliFinding!.classification === "INFO_DISCLOSURE",
      "Detected confirmed database error disclosure from simulated SQL injection on custom parameter"
    );

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 9: FIXTURE ISOLATION & ZERO-CONTAMINATION INVARIANT
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n--- SECTION 9: Fixture Isolation & Zero-Contamination Invariant ---");

    const productionFilesToCheck = [
      path.join(process.cwd(), "src/lib/tester/runner.ts"),
      path.join(process.cwd(), "src/lib/contract/runner.ts"),
      path.join(process.cwd(), "src/lib/security/auth-engine.ts"),
      path.join(process.cwd(), "src/lib/security/authz-engine.ts"),
      path.join(process.cwd(), "src/lib/security/input-engine.ts"),
      path.join(process.cwd(), "src/lib/discovery/planner.ts"),
    ];

    for (const filePath of productionFilesToCheck) {
      const content = fs.readFileSync(filePath, "utf-8");
      const baseName = path.basename(filePath);

      // Invariant A: Production code must never import from src/fixtures/
      const hasFixtureImport = content.includes("@/fixtures/") || content.includes("../fixtures/");
      testAssert(!hasFixtureImport, `Production module ${baseName} has zero imports from fixtures`);

      // Invariant B: Core engines must not hardcode '/books' endpoint
      const hasHardcodedBooks = content.includes('"/books"') || content.includes("'/books'");
      testAssert(!hasHardcodedBooks, `Production module ${baseName} contains no hardcoded '/books' paths`);
    }

    console.log("\n==================================================================");
    console.log(`MULTI-API GENERALIZATION VERIFICATION: ${passedAssertions}/${totalAssertions} ASSERTIONS PASSED`);
    console.log("==================================================================\n");
  } finally {
    server.close();
  }
}

// Execute test suite
runGeneralizationTestSuite()
  .then(() => {
    process.exit(0);
  })
  .catch((err) => {
    console.error("Generalization test suite failed:", err);
    process.exit(1);
  });
