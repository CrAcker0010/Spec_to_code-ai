/**
 * API Forge — Phase 3D-A Automated Injection & Input Validation Security Test Suite
 *
 * Verifies:
 * SECTION 1: Error Signatures & Multi-Family Database Detection Unit Tests
 * SECTION 2: Dynamic Schema Traversal & Input Discovery Unit Tests
 * SECTION 3: Setting Up Controlled 10-Endpoint Local HTTP Test Server
 * SECTION 4: Live SQL Injection Indicator Testing (Safe Delimiters, DB Error Disclosure)
 * SECTION 5: Live NoSQL Injection Indicator Testing (Object Operators & Type Interpretation)
 * SECTION 6: Live Type Confusion, Schema Bypass & Negative Input Validation
 * SECTION 7: Live Stack Trace & Information Disclosure Detection
 * SECTION 8: Safety Gates, Baseline-First Invariants & Strict Credential Redaction
 */

// Enable local testing for automated unit/fixture harness
process.env.ALLOW_LOCAL_TESTING = "true";

import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  detectDatabaseError,
  detectStackTraceDisclosure,
  getSafeSqliMutations,
  getSafeNosqliMutations,
  getSafeTypeConfusionMutations,
  getSafeBoundaryMutations,
} from "../src/lib/security/input-signatures";
import {
  discoverInputsForOperation,
  discoverInputsFromParameter,
  estimateRequestBudget,
} from "../src/lib/security/input-discovery";
import { runInputSecuritySuite } from "../src/lib/security/input-engine";
import type {
  DiscoveredInputField,
  InputTargetEndpoint,
} from "../src/lib/security/input-types";
import type { DiscoveredOperation } from "../src/lib/contract/types";
import type { TestIdentity } from "../src/lib/security/types";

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

async function runInjectionSecurityTests() {
  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 1: ERROR SIGNATURES & MULTI-FAMILY DB DETECTION UNIT TESTS
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 1: Error Signatures & Multi-Family DB Detection");
  console.log("=======================================================");

  const mysqlErr = "Error: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server";
  const mysqlCheck = detectDatabaseError(mysqlErr);
  testAssert(Boolean(mysqlCheck.detected === true && mysqlCheck.engine?.includes("MySQL")), "Signatures: Detects MySQL syntax error");

  const pgErr = "FATAL: syntax error at or near \"FROM\" at character 14 (PSQLException)";
  const pgCheck = detectDatabaseError(pgErr);
  testAssert(Boolean(pgCheck.detected === true && pgCheck.engine?.includes("PostgreSQL")), "Signatures: Detects PostgreSQL syntax error");

  const sqliteErr = "Sqlite3Error: near \"'\": syntax error in SELECT * FROM items WHERE id = ''';";
  const sqliteCheck = detectDatabaseError(sqliteErr);
  testAssert(Boolean(sqliteCheck.detected === true && sqliteCheck.engine?.includes("SQLite")), "Signatures: Detects SQLite syntax error");

  const mssqlErr = "com.microsoft.sqlserver.jdbc.SQLServerException: Unclosed quotation mark before the character string";
  const mssqlCheck = detectDatabaseError(mssqlErr);
  testAssert(Boolean(mssqlCheck.detected === true && mssqlCheck.engine?.includes("Microsoft SQL Server")), "Signatures: Detects MSSQL syntax error");

  const oracleErr = "Oracle.DataAccess.Client.OracleException: ORA-01756: quoted string not properly terminated";
  const oracleCheck = detectDatabaseError(oracleErr);
  testAssert(Boolean(oracleCheck.detected === true && oracleCheck.engine?.includes("Oracle")), "Signatures: Detects Oracle syntax error");

  const genericSqlErr = "SequelizeDatabaseError: SQL syntax error near line 1";
  const genericCheck = detectDatabaseError(genericSqlErr);
  testAssert(Boolean(genericCheck.detected === true && genericCheck.engine?.includes("Generic SQL")), "Signatures: Detects Generic SQL / ORM error");

  const cleanBody = '{"error": "Item not found", "success": false}';
  testAssert(detectDatabaseError(cleanBody).detected === false, "Signatures: Clean application error returns detected: false");

  const nodeStackTrace = `TypeError: Cannot read property 'id' of undefined
    at Object.handle (D:\\api-forge\\src\\server.ts:45:12)
    at Layer.handle (D:\\api-forge\\node_modules\\express\\lib\\router\\layer.js:95:5)`;
  const stackCheck = detectStackTraceDisclosure(nodeStackTrace);
  testAssert(stackCheck.detected === true, "Signatures: Detects Node.js V8 stack trace leak");

  const pythonTraceback = `Traceback (most recent call last):
  File "/var/app/handlers.py", line 42, in get_record
    return db.query(raw_query)`;
  testAssert(detectStackTraceDisclosure(pythonTraceback).detected === true, "Signatures: Detects Python traceback leak");

  testAssert(detectStackTraceDisclosure(cleanBody).detected === false, "Signatures: Clean JSON response returns detected: false for stack trace");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 2: DYNAMIC SCHEMA TRAVERSAL & INPUT DISCOVERY UNIT TESTS
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 2: Dynamic Schema Traversal & Input Discovery");
  console.log("=======================================================");

  const sampleOp: DiscoveredOperation = {
    operationId: "search-users",
    method: "POST",
    path: "/api/users/search",
    summary: "Search users with filters",
    tags: ["users"],
    parameters: [
      {
        name: "limit",
        in: "query",
        required: false,
        schema: { type: "integer", minimum: 1, maximum: 100, default: 20 },
      },
      {
        name: "apiKey",
        in: "header",
        required: true,
        schema: { type: "string" },
      },
    ],
    requestBody: {
      required: true,
      contentTypes: ["application/json"],
      schema: {
        type: "object",
        required: ["query", "profile"],
        properties: {
          query: { type: "string", example: "developer" },
          filterActive: { type: "boolean", default: true },
          profile: {
            type: "object",
            required: ["age"],
            properties: {
              age: { type: "number", minimum: 18 },
              role: { type: "string", enum: ["user", "moderator"] },
            },
          },
        },
      },
    },
    responses: { "200": { statusCode: "200", description: "OK", contentTypes: ["application/json"] } },
    isReadOnly: false,
    isDestructive: false,
    requiresStateChange: false,
  };

  const discovered = discoverInputsForOperation(sampleOp);
  testAssert(discovered.operationId === "search-users", "Discovery: Extracts correct operationId");
  testAssert(discovered.inputs.length === 7, "Discovery: Discovered exactly 7 inputs (limit, apiKey, query, filterActive, profile [object], profile.age, profile.role)");

  const queryInput = discovered.inputs.find((i) => i.name === "limit")!;
  testAssert(queryInput.location === "query" && queryInput.schemaType === "integer", "Discovery: Query param 'limit' mapped to integer");
  testAssert(queryInput.applicableChecks.includes("BOUNDARY_VALIDATION"), "Discovery: Integer includes BOUNDARY_VALIDATION");

  const nestedAgeInput = discovered.inputs.find((i) => i.jsonPath === "profile.age")!;
  testAssert(Boolean(nestedAgeInput && nestedAgeInput.location === "body"), "Discovery: Nested JSON field 'profile.age' traversed via dot notation");

  const budget = estimateRequestBudget([discovered]);
  testAssert(budget.totalEstimatedRequests > 0, "Discovery: Calculates estimated request budget (> 0)");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 3: SETUP CONTROLLED LOCAL TEST SERVER (10 Distinct Endpoints)
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 3: Setting Up Controlled Local Test Server");
  console.log("=======================================================");

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host}`);
    const pathname = url.pathname;
    const authHeader = req.headers["authorization"] || "";

    res.setHeader("Content-Type", "application/json");

    // Endpoint 1: Properly parameterized database-like query
    if (pathname === "/api/secure/search") {
      const q = url.searchParams.get("q") || "";
      // Safe parameterized query behavior: neutral return
      res.statusCode = 200;
      return res.end(JSON.stringify({ status: "success", count: 0, items: [] }));
    }

    // Endpoint 2: Deliberately unsafe input interpretation (SQL syntax error disclosure)
    if (pathname === "/api/vulnerable/search") {
      const q = url.searchParams.get("q") || "";
      if (q.includes("'") || q.includes('"')) {
        res.statusCode = 500;
        return res.end(
          JSON.stringify({
            error: "SQLITE_ERROR: near \"'\": syntax error in SELECT * FROM items WHERE title = '" + q + "'",
            code: 500,
          })
        );
      }
      res.statusCode = 200;
      return res.end(JSON.stringify({ status: "success", count: 1, items: [{ id: 1, title: "book" }] }));
    }

    // Endpoint 3: Correct rejection of invalid types
    if (pathname === "/api/secure/user") {
      let bodyStr = "";
      req.on("data", (chunk) => { bodyStr += chunk; });
      req.on("end", () => {
        try {
          const parsed = JSON.parse(bodyStr || "{}");
          if (parsed.age !== undefined && typeof parsed.age !== "number") {
            res.statusCode = 400;
            return res.end(JSON.stringify({ error: "Validation failed: 'age' must be a valid number" }));
          }
          res.statusCode = 200;
          return res.end(JSON.stringify({ status: "success", user: parsed }));
        } catch {
          res.statusCode = 400;
          return res.end(JSON.stringify({ error: "Invalid JSON" }));
        }
      });
      return;
    }

    // Endpoint 4: Incorrect acceptance of invalid types
    if (pathname === "/api/vulnerable/user") {
      let bodyStr = "";
      req.on("data", (chunk) => { bodyStr += chunk; });
      req.on("end", () => {
        try {
          const parsed = JSON.parse(bodyStr || "{}");
          // Silently accepts string for age without validation!
          res.statusCode = 200;
          return res.end(JSON.stringify({ status: "success", user: parsed }));
        } catch {
          res.statusCode = 400;
          return res.end(JSON.stringify({ error: "Invalid JSON" }));
        }
      });
      return;
    }

    // Endpoint 5: Secure NoSQL filtering (strictly rejects objects)
    if (pathname === "/api/secure/filter") {
      let bodyStr = "";
      req.on("data", (chunk) => { bodyStr += chunk; });
      req.on("end", () => {
        try {
          const parsed = JSON.parse(bodyStr || "{}");
          if (parsed.category !== undefined && typeof parsed.category !== "string") {
            res.statusCode = 400;
            return res.end(JSON.stringify({ error: "Validation failed: 'category' must be a string scalar" }));
          }
          res.statusCode = 200;
          return res.end(JSON.stringify({ status: "success", items: [] }));
        } catch {
          res.statusCode = 400;
          return res.end(JSON.stringify({ error: "Invalid JSON" }));
        }
      });
      return;
    }

    // Endpoint 6: Vulnerable NoSQL filtering (interprets operator object)
    if (pathname === "/api/vulnerable/filter") {
      let bodyStr = "";
      req.on("data", (chunk) => { bodyStr += chunk; });
      req.on("end", () => {
        try {
          const parsed = JSON.parse(bodyStr || "{}");
          // VULNERABILITY: If { category: { $ne: null } } is sent, returns all documents!
          if (parsed.category && typeof parsed.category === "object" && (parsed.category as any)["$ne"] !== undefined) {
            res.statusCode = 200;
            return res.end(JSON.stringify({ status: "success", items: [{ id: 1, secret: "classified_doc" }] }));
          }
          res.statusCode = 200;
          return res.end(JSON.stringify({ status: "success", items: [] }));
        } catch {
          res.statusCode = 400;
          return res.end(JSON.stringify({ error: "Invalid JSON" }));
        }
      });
      return;
    }

    // Endpoint 7: Error disclosure scenario (leaks internal Node.js stack trace on boundary value)
    if (pathname === "/api/vulnerable/error-leak") {
      const val = url.searchParams.get("val") || "";
      if (val === "" || val.includes("null") || val.length > 50) {
        res.statusCode = 500;
        return res.end(
          JSON.stringify({
            error: "Unhandled NullPointerException",
            stack: `TypeError: Cannot read property 'trim' of null
    at Object.validateInput (D:\\api-forge\\src\\handlers\\query.ts:112:15)
    at Layer.handle (D:\\api-forge\\node_modules\\express\\lib\\router\\layer.js:95:5)`,
          })
        );
      }
      res.statusCode = 200;
      return res.end(JSON.stringify({ status: "success", val }));
    }

    // Endpoint 8: Secure error handling scenario (generic 400 with no trace)
    if (pathname === "/api/secure/error-handled") {
      const val = url.searchParams.get("val") || "";
      if (val === "" || val.includes("null") || val.length > 50) {
        res.statusCode = 400;
        return res.end(JSON.stringify({ error: "Invalid request parameter 'val'" }));
      }
      res.statusCode = 200;
      return res.end(JSON.stringify({ status: "success", val }));
    }

    // Endpoint 9: Intentionally Public endpoint
    if (pathname === "/api/public/info") {
      res.statusCode = 200;
      return res.end(JSON.stringify({ system: "API Forge Mock", version: "1.0.0" }));
    }

    // Endpoint 10: Protected endpoint with Bearer auth
    if (pathname === "/api/protected/data") {
      if (authHeader === "Bearer secret-token-valid") {
        res.statusCode = 200;
        return res.end(JSON.stringify({ secretData: "confidential_records_42" }));
      }
      res.statusCode = 401;
      return res.end(JSON.stringify({ error: "Unauthorized" }));
    }

    // Broken baseline endpoint (returns 500)
    if (pathname === "/api/broken/baseline") {
      res.statusCode = 500;
      return res.end(JSON.stringify({ error: "Database down" }));
    }

    res.statusCode = 404;
    res.end(JSON.stringify({ error: "Not found" }));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  console.log(`  [INFO] Controlled injection test server listening at ${baseUrl}`);

  try {
    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 4: LIVE SQL INJECTION INDICATOR TESTING
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 4: Live SQL Injection Indicator Testing");
    console.log("=======================================================");

    const vulnerableSqliTarget: InputTargetEndpoint = {
      operationId: "get-vulnerable-search",
      method: "GET",
      path: "/api/vulnerable/search",
      queryParams: { q: "valid_search" },
      inputs: [
        {
          id: "param-q-vuln",
          name: "q",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "valid_search",
          origin: "AUTO_GENERATED",
          applicableChecks: ["SQLI_INDICATOR"],
        },
      ],
    };

    const vulnSqliRes = await runInputSecuritySuite({
      baseUrl,
      targets: [vulnerableSqliTarget],
      enabledCategories: ["SQLI_INDICATOR"],
    });

    testAssert(vulnSqliRes.success === true, "SQLi Suite: Executes cleanly on vulnerable search");
    testAssert(vulnSqliRes.findings.length > 0, "SQLi Suite: Generated findings for delimiter mutations");

    const dbLeakFinding = vulnSqliRes.findings.find((f) => f.classification === "INFO_DISCLOSURE");
    testAssert(Boolean(dbLeakFinding), "SQLi Suite: Identified raw database error disclosure");
    testAssert(dbLeakFinding?.outcome === "POTENTIAL", "SQLi Suite: Classified database error disclosure as POTENTIAL (not automatically confirmed exploit)");
    testAssert(dbLeakFinding?.severity === "HIGH", "SQLi Suite: Database disclosure marked HIGH severity");
    testAssert(Boolean(dbLeakFinding?.evidence.includes("SQLITE_ERROR")), "SQLi Suite: Evidence records SQLite error signature");

    // Secure counterpart: /api/secure/search
    const secureSqliTarget: InputTargetEndpoint = {
      operationId: "get-secure-search",
      method: "GET",
      path: "/api/secure/search",
      queryParams: { q: "valid_search" },
      inputs: [
        {
          id: "param-q-sec",
          name: "q",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "valid_search",
          origin: "AUTO_GENERATED",
          applicableChecks: ["SQLI_INDICATOR"],
        },
      ],
    };

    const secureSqliRes = await runInputSecuritySuite({
      baseUrl,
      targets: [secureSqliTarget],
      enabledCategories: ["SQLI_INDICATOR"],
    });

    testAssert(secureSqliRes.summary.confirmed === 0, "SQLi Suite: Secure endpoint has 0 confirmed vulnerabilities");
    testAssert(secureSqliRes.summary.potential === 0, "SQLi Suite: Secure endpoint has 0 potential SQLi findings (no false alarm)");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 5: LIVE NoSQL INJECTION INDICATOR TESTING
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 5: Live NoSQL Injection Indicator Testing");
    console.log("=======================================================");

    const vulnerableNosqliTarget: InputTargetEndpoint = {
      operationId: "post-vulnerable-filter",
      method: "POST",
      path: "/api/vulnerable/filter",
      body: { category: "books" },
      confirmedMutationApproved: true,
      inputs: [
        {
          id: "body-category-vuln",
          name: "category",
          location: "body",
          schemaType: "string",
          required: true,
          sampleValidValue: "books",
          origin: "AUTO_GENERATED",
          applicableChecks: ["NOSQLI_INDICATOR"],
        },
      ],
    };

    const vulnNosqliRes = await runInputSecuritySuite({
      baseUrl,
      targets: [vulnerableNosqliTarget],
      enabledCategories: ["NOSQLI_INDICATOR"],
      confirmedMutationApproved: true,
    });

    const nosqlFinding = vulnNosqliRes.findings.find((f) => f.checkCategory === "NOSQLI_INDICATOR");
    testAssert(Boolean(nosqlFinding), "NoSQL Suite: Generated finding for operator interpretation probe");
    testAssert(nosqlFinding?.outcome === "CONFIRMED", "NoSQL Suite: Operator interpretation verified with CONFIRMED verdict");
    testAssert(nosqlFinding?.classification === "VULNERABILITY", "NoSQL Suite: Classified as VULNERABILITY");
    testAssert(nosqlFinding?.severity === "HIGH", "NoSQL Suite: Marked HIGH severity");
    testAssert(Boolean(nosqlFinding?.evidence.includes("$ne")), "NoSQL Suite: Evidence records NoSQL $ne operator injection");

    // Secure counterpart: /api/secure/filter
    const secureNosqliTarget: InputTargetEndpoint = {
      operationId: "post-secure-filter",
      method: "POST",
      path: "/api/secure/filter",
      body: { category: "books" },
      confirmedMutationApproved: true,
      inputs: [
        {
          id: "body-category-sec",
          name: "category",
          location: "body",
          schemaType: "string",
          required: true,
          sampleValidValue: "books",
          origin: "AUTO_GENERATED",
          applicableChecks: ["NOSQLI_INDICATOR"],
        },
      ],
    };

    const secureNosqliRes = await runInputSecuritySuite({
      baseUrl,
      targets: [secureNosqliTarget],
      enabledCategories: ["NOSQLI_INDICATOR"],
      confirmedMutationApproved: true,
    });

    testAssert(secureNosqliRes.summary.confirmed === 0, "NoSQL Suite: Secure scalar endpoint has 0 confirmed vulnerabilities");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 6: LIVE TYPE CONFUSION & NEGATIVE VALIDATION TESTING
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 6: Live Type Confusion & Negative Validation");
    console.log("=======================================================");

    // Vulnerable user route accepting string for age
    const vulnerableTypeTarget: InputTargetEndpoint = {
      operationId: "post-vulnerable-user",
      method: "POST",
      path: "/api/vulnerable/user",
      body: { name: "alice", age: 25 },
      confirmedMutationApproved: true,
      inputs: [
        {
          id: "body-age-vuln",
          name: "age",
          location: "body",
          schemaType: "number",
          required: true,
          sampleValidValue: 25,
          origin: "AUTO_GENERATED",
          applicableChecks: ["TYPE_CONFUSION"],
        },
      ],
    };

    const vulnTypeRes = await runInputSecuritySuite({
      baseUrl,
      targets: [vulnerableTypeTarget],
      enabledCategories: ["TYPE_CONFUSION"],
      confirmedMutationApproved: true,
    });

    const typeFinding = vulnTypeRes.findings.find((f) => f.classification === "CONTRACT_VIOLATION");
    testAssert(Boolean(typeFinding), "Type Confusion: Detected unvalidated string accepted for numeric field");
    testAssert(typeFinding?.outcome === "POTENTIAL", "Type Confusion: Classified as POTENTIAL contract violation");

    // Secure user route rejecting non-numeric string with 400
    const secureTypeTarget: InputTargetEndpoint = {
      operationId: "post-secure-user",
      method: "POST",
      path: "/api/secure/user",
      body: { name: "alice", age: 25 },
      confirmedMutationApproved: true,
      inputs: [
        {
          id: "body-age-sec",
          name: "age",
          location: "body",
          schemaType: "number",
          required: true,
          sampleValidValue: 25,
          origin: "AUTO_GENERATED",
          applicableChecks: ["TYPE_CONFUSION"],
        },
      ],
    };

    const secureTypeRes = await runInputSecuritySuite({
      baseUrl,
      targets: [secureTypeTarget],
      enabledCategories: ["TYPE_CONFUSION"],
      confirmedMutationApproved: true,
    });

    testAssert(secureTypeRes.summary.confirmed === 0, "Type Confusion: Secure endpoint has 0 confirmed issues");
    testAssert(secureTypeRes.summary.potential === 0, "Type Confusion: Secure endpoint has 0 potential issues");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 7: LIVE STACK TRACE & INFORMATION DISCLOSURE
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 7: Live Stack Trace & Information Disclosure");
    console.log("=======================================================");

    const vulnerableErrorTarget: InputTargetEndpoint = {
      operationId: "get-error-leak",
      method: "GET",
      path: "/api/vulnerable/error-leak",
      queryParams: { val: "valid_input" },
      inputs: [
        {
          id: "param-val-vuln",
          name: "val",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "valid_input",
          origin: "AUTO_GENERATED",
          applicableChecks: ["BOUNDARY_VALIDATION"],
        },
      ],
    };

    const vulnErrorRes = await runInputSecuritySuite({
      baseUrl,
      targets: [vulnerableErrorTarget],
      enabledCategories: ["BOUNDARY_VALIDATION"],
    });

    const stackFinding = vulnErrorRes.findings.find(
      (f) => f.classification === "INFO_DISCLOSURE" && f.evidence.includes("Trace:")
    );
    testAssert(Boolean(stackFinding), "Error Disclosure: Identified unhandled stack trace leakage");
    testAssert(stackFinding?.severity === "MEDIUM", "Error Disclosure: Classified with MEDIUM severity");

    // Secure error handling counterpart
    const secureErrorTarget: InputTargetEndpoint = {
      operationId: "get-error-handled",
      method: "GET",
      path: "/api/secure/error-handled",
      queryParams: { val: "valid_input" },
      inputs: [
        {
          id: "param-val-sec",
          name: "val",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "valid_input",
          origin: "AUTO_GENERATED",
          applicableChecks: ["BOUNDARY_VALIDATION"],
        },
      ],
    };

    const secureErrorRes = await runInputSecuritySuite({
      baseUrl,
      targets: [secureErrorTarget],
      enabledCategories: ["BOUNDARY_VALIDATION"],
    });

    const falseStackFinding = secureErrorRes.findings.find((f) => f.classification === "INFO_DISCLOSURE");
    testAssert(!falseStackFinding, "Error Disclosure: Properly handled error is not flagged as stack leak");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 8: SAFETY GATES, INVARIANTS & CREDENTIAL REDACTION
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 8: Safety Gates, Invariants & Credential Redaction");
    console.log("=======================================================");

    // Invariant 1: Failing baseline must result in INCONCLUSIVE (never claim vulnerability)
    const brokenBaselineTarget: InputTargetEndpoint = {
      operationId: "get-broken-baseline",
      method: "GET",
      path: "/api/broken/baseline",
      inputs: [
        {
          id: "param-dummy",
          name: "dummy",
          location: "query",
          schemaType: "string",
          required: false,
          sampleValidValue: "1",
          origin: "AUTO_GENERATED",
          applicableChecks: ["SQLI_INDICATOR"],
        },
      ],
    };

    const brokenRes = await runInputSecuritySuite({
      baseUrl,
      targets: [brokenBaselineTarget],
    });

    testAssert(brokenRes.summary.inconclusive === 1, "Invariant: Failing baseline marked INCONCLUSIVE");
    testAssert(brokenRes.summary.confirmed === 0, "Invariant: Failing baseline produces 0 confirmed vulnerabilities");

    // Invariant 2: Mutation method without approval must be safely skipped
    const unapprovedMutationTarget: InputTargetEndpoint = {
      operationId: "post-unapproved-mutation",
      method: "POST",
      path: "/api/secure/user",
      body: { name: "test", age: 30 },
      confirmedMutationApproved: false, // NOT APPROVED
      inputs: [
        {
          id: "body-name",
          name: "name",
          location: "body",
          schemaType: "string",
          required: true,
          sampleValidValue: "test",
          origin: "AUTO_GENERATED",
          applicableChecks: ["SQLI_INDICATOR"],
        },
      ],
    };

    const unapprovedRes = await runInputSecuritySuite({
      baseUrl,
      targets: [unapprovedMutationTarget],
      confirmedMutationApproved: false,
    });

    testAssert(unapprovedRes.summary.inconclusive === 1, "Safety Gate: Unapproved mutation operation marked INCONCLUSIVE");
    testAssert(
      unapprovedRes.findings[0].title.includes("Mutation Skipped"),
      "Safety Gate: Finding title indicates mutation was skipped safely"
    );

    // Invariant 3: Credential Redaction
    const authIdentity: TestIdentity = {
      id: "sec-identity",
      name: "Security Tester Account",
      credential: { scheme: "bearer", token: "secret-token-valid" },
    };

    const protectedTarget: InputTargetEndpoint = {
      operationId: "get-protected-data",
      method: "GET",
      path: "/api/protected/data",
      inputs: [
        {
          id: "query-token-param",
          name: "ref",
          location: "query",
          schemaType: "string",
          required: false,
          sampleValidValue: "123",
          origin: "AUTO_GENERATED",
          applicableChecks: ["SQLI_INDICATOR"],
        },
      ],
    };

    const authRes = await runInputSecuritySuite({
      baseUrl,
      identity: authIdentity,
      targets: [protectedTarget],
      enabledCategories: ["SQLI_INDICATOR"],
    });

    testAssert(authRes.success === true, "Auth Target: Successfully ran input suite with authenticated identity");
    const serializedReport = JSON.stringify(authRes);
    testAssert(
      !serializedReport.includes("secret-token-valid"),
      "Invariant: Bearer token is NEVER leaked into traces, previews, or evidence strings"
    );

  } finally {
    server.close();
  }

  console.log("\n=======================================================");
  console.log(`Phase 3D-A Injection & Input Security Tests Finished!`);
  console.log(`Passed Assertions: ${passedAssertions} / ${totalAssertions}`);
  console.log("=======================================================\n");
}

runInjectionSecurityTests().catch((err) => {
  console.error("Test execution failed:", err);
  process.exit(1);
});
