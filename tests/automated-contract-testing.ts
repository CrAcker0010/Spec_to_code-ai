/**
 * API Forge — Automated OpenAPI Contract Testing & Negative Fixtures Suite
 *
 * Implements Phase 3B Automated Verification:
 * 1. Document parsing (3.0.x and 3.1.x, JSON and YAML)
 * 2. Security: External $ref rejection & circular reference handling
 * 3. Schema validation: All 15 required negative contract violation cases
 * 4. Live contract testing against generated Library Management API on port 3001
 * 5. Fixture-based negative API testing
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { spawn, type ChildProcess } from "node:child_process";
import { parseOpenApiDocument, resolveRefsDeep } from "../src/lib/contract/parser";
import { discoverOperations, generateSampleFromSchema } from "../src/lib/contract/discovery";
import {
  validateJsonSchema,
  validateResponseContract,
  validateRequestContract,
} from "../src/lib/contract/validator";
import { runContractTestSuite, runSingleContractTest } from "../src/lib/contract/runner";
import type { DiscoveredOperation } from "../src/lib/contract/types";
import type { TransportResponse } from "../src/lib/tester/transport";
import type { ApiDefinition } from "../src/lib/ai/provider";
import { generateOpenApiSpec } from "../src/lib/codegen/openapi";
import { generateExpressProject } from "../src/lib/codegen/express";

// Enable local testing for fixture runs
process.env.ALLOW_LOCAL_TESTING = "true";

let passedCount = 0;
let failedCount = 0;

function assert(condition: boolean, testName: string, detail?: string) {
  if (condition) {
    passedCount++;
    console.log(`  [PASS] ${testName}`);
  } else {
    failedCount++;
    console.error(`  [FAIL] ${testName} ${detail ? `(${detail})` : ""}`);
  }
}

// ────────────────────────────────────────────────────────────────────────────
// SECTION 1: OpenAPI Document Parsing & Security Layer
// ────────────────────────────────────────────────────────────────────────────
function runParsingAndSecurityTests() {
  console.log("\n=======================================================");
  console.log("SECTION 1: OpenAPI Ingestion, Formats & Security");
  console.log("=======================================================");

  // 1. Valid OpenAPI 3.0 JSON
  const json30 = JSON.stringify({
    openapi: "3.0.3",
    info: { title: "API 3.0", version: "1.0.0" },
    paths: {
      "/items": {
        get: {
          summary: "List items",
          responses: { "200": { description: "OK" } },
        },
      },
    },
  });
  const parsed30 = parseOpenApiDocument(json30);
  assert(parsed30.openapiVersion === "3.0.3", "Parser: Ingests OpenAPI 3.0.x JSON document");

  // 2. Valid OpenAPI 3.1 YAML
  const yaml31 = `
openapi: 3.1.0
info:
  title: API 3.1 YAML
  version: 2.0.0
paths:
  /users:
    get:
      summary: List users
      responses:
        "200":
          description: Users list
`;
  const parsedYaml = parseOpenApiDocument(yaml31);
  assert(parsedYaml.openapiVersion === "3.1.0", "Parser: Ingests OpenAPI 3.1.x YAML document");
  assert(parsedYaml.title === "API 3.1 YAML", "Parser: Correctly extracts title from YAML");

  // 3. Case 11: Rejects Invalid YAML / JSON
  let malformedCaught = false;
  try {
    parseOpenApiDocument("{ not valid json : [[::");
  } catch (e) {
    malformedCaught = true;
  }
  assert(malformedCaught, "Case 11: Rejects malformed JSON/YAML document with error");

  // 4. Rejects Swagger 2.0
  let swaggerCaught = false;
  try {
    parseOpenApiDocument(JSON.stringify({ swagger: "2.0", info: { title: "Old", version: "1.0" }, paths: {} }));
  } catch (e) {
    swaggerCaught = true;
    assert((e as Error).message.includes("Swagger 2.0 is not supported"), "Parser: Explains Swagger 2.0 upgrade requirement");
  }
  assert(swaggerCaught, "Parser: Rejects unsupported Swagger 2.0");

  // 5. Case 12: Rejects External and File-based $ref References
  const docWithHttpRef = {
    openapi: "3.1.0",
    info: { title: "External Ref Attack", version: "1.0.0" },
    paths: {
      "/data": {
        get: {
          responses: {
            "200": {
              content: {
                "application/json": {
                  schema: { $ref: "https://evil-attacker.com/malicious.json" },
                },
              },
            },
          },
        },
      },
    },
  };

  let externalRefBlocked = false;
  try {
    resolveRefsDeep(docWithHttpRef.paths, docWithHttpRef);
  } catch (e) {
    externalRefBlocked = true;
    assert((e as Error).message.includes("External $ref reference"), "Case 12: External HTTP(S) $ref blocked with security error");
  }
  assert(externalRefBlocked, "Case 12: Security layer prevents external $ref fetching");

  const docWithFileRef = {
    openapi: "3.1.0",
    info: { title: "File Ref Attack", version: "1.0.0" },
    paths: {
      "/secret": {
        get: {
          responses: {
            "200": {
              schema: { $ref: "file:///etc/passwd" },
            },
          },
        },
      },
    },
  };
  let fileRefBlocked = false;
  try {
    resolveRefsDeep(docWithFileRef.paths, docWithFileRef);
  } catch (e) {
    fileRefBlocked = true;
  }
  assert(fileRefBlocked, "Case 12: File-based $ref (file://) rejected immediately");

  // 6. Case 15: Circular Schema Handling Without Stack Overflow
  const circularDoc: Record<string, unknown> = {
    openapi: "3.1.0",
    info: { title: "Circular API", version: "1.0.0" },
    components: {
      schemas: {
        Node: {
          type: "object",
          properties: {
            id: { type: "string" },
            child: { $ref: "#/components/schemas/Node" }, // Directly recursive!
          },
        },
      },
    },
    paths: {
      "/nodes": {
        get: {
          responses: {
            "200": {
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Node" },
                },
              },
            },
          },
        },
      },
    },
  };

  let circularHandled = false;
  try {
    const resolvedCircular = resolveRefsDeep(circularDoc.paths, circularDoc);
    circularHandled = true;
    assert(resolvedCircular !== undefined, "Case 15: Circular $ref resolves gracefully without recursion crash");
  } catch (e) {
    assert(false, "Case 15: Threw recursion error: " + (e as Error).message);
  }
  assert(circularHandled, "Case 15: Call stack defended against cyclic structures");

  // 7. Case 13: Nullable Handling (3.0 nullable: true vs 3.1 type array)
  const schema30 = { type: "string", nullable: true };
  const normalized = resolveRefsDeep(schema30, {}) as Record<string, unknown>;
  assert(
    Array.isArray(normalized["type"]) && (normalized["type"] as string[]).includes("null"),
    "Case 13: OpenAPI 3.0 'nullable: true' converted to JSON Schema type: ['string', 'null']"
  );
}

// ────────────────────────────────────────────────────────────────────────────
// SECTION 2: Negative Contract Validation Cases (All 15 Required Violations)
// ────────────────────────────────────────────────────────────────────────────
function runNegativeContractValidationCases() {
  console.log("\n=======================================================");
  console.log("SECTION 2: 15 Core Negative Contract Violation Cases");
  console.log("=======================================================");

  const dummyOperation: DiscoveredOperation = {
    operationId: "getSampleBook",
    method: "GET",
    path: "/books/{id}",
    summary: "Sample book",
    tags: ["Books"],
    parameters: [
      { name: "id", in: "path", required: true, schema: { type: "string" } },
      { name: "includeDetails", in: "query", required: true, schema: { type: "boolean" } },
    ],
    requestBody: {
      required: true,
      contentTypes: ["application/json"],
      schema: {
        type: "object",
        properties: {
          title: { type: "string" },
          price: { type: "number", minimum: 0 },
        },
        required: ["title", "price"],
      },
    },
    responses: {
      "200": {
        statusCode: "200",
        description: "Success",
        contentTypes: ["application/json"],
        schema: {
          type: "object",
          properties: {
            id: { type: "string" },
            title: { type: "string" },
            price: { type: "number", minimum: 0 },
            status: { type: "string", enum: ["available", "reserved", "archived"] },
            metadata: {
              type: "object",
              properties: { pages: { type: "integer" } },
              required: ["pages"],
            },
            tags: {
              type: "array",
              items: { type: "string" },
            },
          },
          required: ["id", "title", "price", "status"],
          additionalProperties: false,
        },
        headers: {
          "x-request-id": {
            name: "x-request-id",
            required: true,
            schema: { type: "string" },
          },
        },
      },
      "404": {
        statusCode: "404",
        description: "Not found",
        contentTypes: ["application/json"],
      },
    },
    isReadOnly: true,
    isDestructive: false,
    requiresStateChange: false,
  };

  // Helper to create mock transport response
  function createMockResponse(overrides: Partial<TransportResponse> = {}): TransportResponse {
    return {
      statusCode: 200,
      statusMessage: "OK",
      headers: { "content-type": "application/json", "x-request-id": "req-123" },
      rawBody: "{}",
      jsonBody: {},
      durationMs: 25,
      preview: { headers: {}, bodySnippet: "{}", sizeBytes: 2, isJson: true },
      redirectsFollowed: 0,
      finalUrl: "http://api.example.com/books/1",
      ...overrides,
    };
  }

  // ── Case 1: Missing Required Response Property ──
  const missingPropBody = { id: "1", title: "Valid Title" /* missing 'price' and 'status' */ };
  const resCase1 = validateResponseContract(dummyOperation, createMockResponse({ jsonBody: missingPropBody }));
  assert(!resCase1.valid, "Case 1: Rejects response missing required properties");
  assert(resCase1.mismatches.some((m) => m.location.includes("price")), "Case 1: Identifies exact missing field path 'response.body.price'");

  // ── Case 2: Wrong Field Type ──
  const wrongTypeBody = { id: "1", title: "Clean Code", price: "twenty-dollars" /* string instead of number */, status: "available" };
  const resCase2 = validateResponseContract(dummyOperation, createMockResponse({ jsonBody: wrongTypeBody }));
  assert(!resCase2.valid, "Case 2: Rejects response with wrong field type");
  assert(resCase2.mismatches.some((m) => m.location === "response.body.price" && m.message.includes("number")), "Case 2: Pinpoints expected number vs actual string at 'response.body.price'");

  // ── Case 3: Invalid Enum Value ──
  const invalidEnumBody = { id: "1", title: "Clean Code", price: 29.99, status: "invalid-status-xyz" };
  const resCase3 = validateResponseContract(dummyOperation, createMockResponse({ jsonBody: invalidEnumBody }));
  assert(!resCase3.valid, "Case 3: Rejects invalid enum value");
  assert(resCase3.mismatches.some((m) => m.location === "response.body.status" && m.message.includes("must be one of")), "Case 3: Explains enum mismatch at 'response.body.status'");

  // ── Case 4: Unexpected Status Code ──
  const unexpectedStatusRes = createMockResponse({ statusCode: 500 });
  const resCase4 = validateResponseContract(dummyOperation, unexpectedStatusRes);
  assert(!resCase4.valid, "Case 4: Rejects undocumented HTTP status code (500)");
  assert(resCase4.mismatches.some((m) => m.location === "response.status"), "Case 4: Mismatch recorded at 'response.status'");

  // ── Case 5: Wrong Content-Type ──
  const wrongCtRes = createMockResponse({
    headers: { "content-type": "text/html; charset=utf-8", "x-request-id": "123" },
    jsonBody: { id: "1", title: "T", price: 10, status: "available" },
  });
  const resCase5 = validateResponseContract(dummyOperation, wrongCtRes);
  assert(!resCase5.valid, "Case 5: Rejects incorrect Content-Type (text/html instead of application/json)");
  assert(resCase5.mismatches.some((m) => m.location.includes("content-type")), "Case 5: Flags Content-Type discrepancy");

  // ── Case 6: Invalid Nested Object ──
  const invalidNestedBody = {
    id: "1",
    title: "T",
    price: 10,
    status: "available",
    metadata: { pages: "not-an-integer" }, // wrong nested type!
  };
  const resCase6 = validateResponseContract(dummyOperation, createMockResponse({ jsonBody: invalidNestedBody }));
  assert(!resCase6.valid, "Case 6: Rejects invalid nested object property");
  assert(resCase6.mismatches.some((m) => m.location === "response.body.metadata.pages"), "Case 6: Pinpoints exact deep nested path 'response.body.metadata.pages'");

  // ── Case 7: Invalid Array Element ──
  const invalidArrayBody = {
    id: "1",
    title: "T",
    price: 10,
    status: "available",
    tags: ["architecture", 12345 /* number inside string array */],
  };
  const resCase7 = validateResponseContract(dummyOperation, createMockResponse({ jsonBody: invalidArrayBody }));
  assert(!resCase7.valid, "Case 7: Rejects invalid array element type");
  assert(resCase7.mismatches.some((m) => m.location === "response.body.tags[1]"), "Case 7: Pinpoints array index 'response.body.tags[1]'");

  // ── Case 8: Forbidden Additional Property ──
  const extraPropBody = {
    id: "1",
    title: "T",
    price: 10,
    status: "available",
    unexpectedExtraField: "should-be-rejected",
  };
  const resCase8 = validateResponseContract(dummyOperation, createMockResponse({ jsonBody: extraPropBody }));
  assert(!resCase8.valid, "Case 8: Rejects unpermitted additionalProperty (additionalProperties: false)");
  assert(resCase8.mismatches.some((m) => m.location.includes("unexpectedExtraField")), "Case 8: Identifies prohibited property name");

  // ── Case 9: Missing Required Request Parameter ──
  const reqCase9 = validateRequestContract(dummyOperation, {
    pathParams: {}, // Missing required 'id'
    queryParams: {}, // Missing required 'includeDetails'
  });
  assert(!reqCase9.valid, "Case 9: Rejects request missing required path/query parameters");
  assert(reqCase9.isConfigurationError === true, "Case 9: Correctly tags error as configuration failure");

  // ── Case 10: Invalid Request Body ──
  const reqCase10 = validateRequestContract(dummyOperation, {
    pathParams: { id: "1" },
    queryParams: { includeDetails: true },
    body: { title: "Title", price: -50 /* violates minimum: 0 */ },
  });
  assert(!reqCase10.valid, "Case 10: Rejects request body violating schema constraints (price < 0)");
  assert(reqCase10.mismatches.some((m) => m.location === "request.body.price"), "Case 10: Reports request body validation failure location");

  // ── Case 14: Invalid / Missing Required Response Header ──
  const missingHeaderRes = createMockResponse({
    headers: { "content-type": "application/json" }, // Missing 'x-request-id'
    jsonBody: { id: "1", title: "T", price: 10, status: "available" },
  });
  const resCase14 = validateResponseContract(dummyOperation, missingHeaderRes);
  assert(!resCase14.valid, "Case 14: Rejects response missing required header 'x-request-id'");
  assert(resCase14.mismatches.some((m) => m.location.includes("x-request-id")), "Case 14: Reports missing response header");
}

// ────────────────────────────────────────────────────────────────────────────
// SECTION 3: Live Contract Testing against Generated Library Management API
// ────────────────────────────────────────────────────────────────────────────
const LIBRARY_DEF: ApiDefinition = {
  name: "Library Management API",
  description: "REST API for managing cataloged books",
  resources: [
    {
      name: "books",
      fields: [
        { name: "id", type: "string", required: true },
        { name: "title", type: "string", required: true },
        { name: "author", type: "string", required: true },
        { name: "isbn", type: "string", required: true },
        { name: "available", type: "boolean", required: true },
      ],
      operations: ["create", "read", "update", "delete", "list"],
    },
  ],
};

const TARGET_PORT = 3001;
const TARGET_BASE = `http://localhost:${TARGET_PORT}`;
const FIXTURE_DIR = path.resolve("./temp-fixtures/contract-library-api");

async function runLiveContractIntegration() {
  console.log("\n=======================================================");
  console.log("SECTION 3: Live Contract Testing on Generated Library API");
  console.log("=======================================================");

  let serverProcess: ChildProcess | null = null;

  try {
    // 1. Generate project
    if (fs.existsSync(FIXTURE_DIR)) {
      fs.rmSync(FIXTURE_DIR, { recursive: true, force: true });
    }
    fs.mkdirSync(FIXTURE_DIR, { recursive: true });

    const openApiSpec = generateOpenApiSpec(LIBRARY_DEF);
    const specString = JSON.stringify(openApiSpec, null, 2);
    const files = generateExpressProject(LIBRARY_DEF, openApiSpec);

    for (const f of files) {
      const full = path.join(FIXTURE_DIR, f.path);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, f.content, "utf8");
    }

    // Link root node_modules
    const rootNodeModules = path.resolve("./node_modules");
    try {
      fs.symlinkSync(rootNodeModules, path.join(FIXTURE_DIR, "node_modules"), "junction");
    } catch {
      // Junction exists or fallback
    }

    console.log(`  [Live] Starting Library API on port ${TARGET_PORT}...`);
    serverProcess = spawn("node", ["src/app.js"], {
      cwd: FIXTURE_DIR,
      env: { ...process.env, PORT: String(TARGET_PORT), NODE_PATH: rootNodeModules },
      stdio: "pipe",
    });

    // Wait for health
    let healthy = false;
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 400));
      try {
        const h = await fetch(`${TARGET_BASE}/health`);
        if (h.ok) {
          healthy = true;
          break;
        }
      } catch {}
    }
    assert(healthy, "Live: Library Management API healthy on port 3001");

    // 2. Discover operations from the generated OpenAPI 3.1 specification
    const doc = parseOpenApiDocument(specString);
    const summary = discoverOperations(doc);
    assert(summary.operations.length >= 4, "Live: Discovered at least 4 CRUD operations from openapi.json");

    // 3. Execute Contract Tests via runContractTestSuite
    console.log("  [Live] Executing full contract test suite against port 3001...");
    const contractRes = await runContractTestSuite({
      baseUrl: TARGET_BASE,
      specContent: specString,
      fixtures: {
        createBook: {
          body: {
            title: "The Pragmatic Programmer",
            author: "Andy Hunt",
            isbn: "978-0201616224",
            available: true,
          },
        },
        deleteBookById: {
          confirmedDestructive: true,
        },
      },
      timeoutMs: 5000,
    });

    console.log(`  [Live Summary] Total: ${contractRes.summary.total} | Passed: ${contractRes.summary.passed} | Failed: ${contractRes.summary.failed} | Errors: ${contractRes.summary.errors} | Skipped: ${contractRes.summary.skipped}`);

    for (const r of contractRes.results) {
      console.log(`    Operation [${r.operationId}] ${r.method} ${r.path} -> ${r.status} (HTTP ${r.httpStatus})`);
      if (r.mismatches.length > 0) {
        for (const m of r.mismatches) {
          console.log(`      Mismatch at ${m.location}: ${m.message}`);
        }
      }
    }

    assert(contractRes.summary.passed >= 3, "Live: Operations successfully validated against OpenAPI 3.1 schema");
    assert(contractRes.summary.errors === 0, "Live: Zero unhandled transport or network errors");

    // 4. Test a deliberately broken contract against live port 3001
    console.log("  [Live] Running negative contract test with broken expectations...");
    const brokenSpec = JSON.stringify({
      openapi: "3.1.0",
      info: { title: "Broken Library Spec", version: "1.0.0" },
      paths: {
        "/books": {
          get: {
            summary: "List books but expect impossible schema",
            operationId: "listBooksBroken",
            responses: {
              "200": {
                description: "List of books",
                content: {
                  "application/json": {
                    schema: {
                      type: "object", // Real API returns an ARRAY, not an object!
                      properties: { unexpectedKey: { type: "number" } },
                      required: ["unexpectedKey"],
                    },
                  },
                },
              },
            },
          },
        },
      },
    });

    const brokenRes = await runContractTestSuite({
      baseUrl: TARGET_BASE,
      specContent: brokenSpec,
    });

    assert(brokenRes.summary.failed === 1, "Live Negative: Real API response truthfully flagged as FAIL against broken contract");
    const brokenMismatches = brokenRes.results[0].mismatches;
    assert(brokenMismatches.some((m) => m.location === "response.body" && m.message.includes("object")), "Live Negative: Caught expected object vs actual array at 'response.body'");

  } finally {
    if (serverProcess) {
      serverProcess.kill("SIGKILL");
    }
    if (fs.existsSync(FIXTURE_DIR)) {
      try {
        fs.rmSync(FIXTURE_DIR, { recursive: true, force: true });
      } catch {}
    }
  }
}

async function main() {
  try {
    runParsingAndSecurityTests();
    runNegativeContractValidationCases();
    await runLiveContractIntegration();

    console.log("\n=======================================================");
    console.log(`PHASE 3B AUTOMATED VERIFICATION: ${passedCount} PASSED, ${failedCount} FAILED`);
    console.log("=======================================================");

    if (failedCount > 0) {
      process.exit(1);
    }
  } catch (err) {
    console.error("Fatal test suite error:", err);
    process.exit(1);
  }
}

main();
