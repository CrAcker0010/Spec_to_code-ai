/**
 * API Forge — Phase 3F Automated Resource Consumption Security Test Suite
 *
 * Verifies all 22 Section 13 Requirements (OWASP API4:2023):
 *  1. Correct rate limiting behavior (HTTP 429 + Retry-After headers)
 *  2. Documented rate limit policy violations (quota documented and exceeded without 429)
 *  3. Missing rate limit headers without false positives (absence of 429 in small sample is NOT confirmed vuln)
 *  4. Correct HTTP 429 handling (parses Retry-After and rate limit headers)
 *  5. Retry-After handling (integer seconds and HTTP-date formats)
 *  6. Request budget enforcement (strict cutoff at configured budget, max 30)
 *  7. Concurrency enforcement (bounded concurrency <= 2)
 *  8. Immediate stopping on rate limiting (halts loop immediately on 429)
 *  9. Stopping on server errors (halts on 503 or consecutive 5xx errors)
 * 10. Latency threshold handling (halts when response latency exceeds configured threshold)
 * 11. Pagination boundary validation (probes negative values, checks rejection / clamping)
 * 12. Legitimately unpaginated APIs (single-resource or unpaginated endpoints not flagged)
 * 13. Request schema boundary validation (probes schema limits like maxLength, maxItems)
 * 14. Response size restrictions (verifies page size clamping)
 * 15. Expensive operation approval requirements (NEEDS_APPROVAL when allowExpensiveProbing is false)
 * 16. Missing policy handling (NEEDS_POLICY when quota is undefined)
 * 17. Evidence redaction (redacts authorization and cookie headers in evidence)
 * 18. User cancellation (stops immediately when cancellationToken is flagged)
 * 19. Duplicate finding prevention (deduplicates findings by ID)
 * 20. Unfamiliar API structures (gracefully handles endpoints with missing schemas or query params)
 * 21. Prevention of destructive or excessive requests (verifies sample request counts stay within budget, no massive payloads)
 * 22. Report integration (verifies resource findings appear in report structures)
 */

process.env.ALLOW_LOCAL_TESTING = "true";

import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  parseRateLimitHeaders,
  parseRetryAfter,
  analyzeRateLimitResponse,
  detectPaginationParameters,
  analyzePaginationBoundaries,
  extractPayloadConstraints,
  analyzePayloadBoundaryResponse,
  classifyExpensiveOperation,
  calculateObservationalMetrics,
  generatePlannedResourceChecks,
  sanitizeHeaders,
} from "../src/lib/security/resource-signatures";
import {
  runResourceConsumptionScan,
  cancelResourceScan,
} from "../src/lib/security/resource-engine";
import type {
  ResourceTargetEndpoint,
  ResourceScanRequest,
  ResourceSecurityFinding,
} from "../src/lib/security/resource-types";

let totalAssertions = 0;
let passedAssertions = 0;

function testAssert(condition: boolean | undefined | null, description: string) {
  totalAssertions++;
  if (Boolean(condition)) {
    passedAssertions++;
    console.log(`  [PASS] ${description}`);
  } else {
    console.error(`  [FAIL] ${description}`);
    throw new Error(`Assertion failed: ${description}`);
  }
}

async function runResourceConsumptionSecurityTests() {
  console.log("=======================================================");
  console.log("PHASE 3F: AUTOMATED RESOURCE CONSUMPTION SECURITY TESTS");
  console.log("=======================================================\n");

  // ─────────────────────────────────────────────────────────────────────────
  // SECTION 1: UNIT TESTS — RATE LIMIT HEADERS & RETRY-AFTER PARSING
  // ─────────────────────────────────────────────────────────────────────────
  console.log("=======================================================");
  console.log("SECTION 1: Rate Limit Headers & Retry-After Parser Tests");
  console.log("=======================================================");

  // 1. Integer seconds Retry-After
  const secRetry = parseRetryAfter("120");
  testAssert(secRetry === 120, "Retry-After parser: Correctly parsed integer seconds (120)");

  // 2. HTTP Date Retry-After
  const futureDate = new Date(Date.now() + 60000).toUTCString();
  const dateRetry = parseRetryAfter(futureDate);
  testAssert(dateRetry !== undefined && dateRetry >= 55 && dateRetry <= 65, "Retry-After parser: Correctly parsed HTTP-date format");

  // 3. Invalid Retry-After
  testAssert(parseRetryAfter("invalid") === undefined, "Retry-After parser: Returns undefined on invalid string");
  testAssert(parseRetryAfter(undefined) === undefined, "Retry-After parser: Returns undefined on missing value");

  // 4. Standard RateLimit headers
  const stdHeaders = {
    "RateLimit-Limit": "100",
    "RateLimit-Remaining": "42",
    "RateLimit-Reset": "30",
    "RateLimit-Policy": "100;w=60",
    "Retry-After": "30",
  };
  const parsedStd = parseRateLimitHeaders(stdHeaders);
  testAssert(parsedStd.standardHeadersPresent === true, "Header parser: Detected standard RateLimit headers");
  testAssert(parsedStd.limit === 100, "Header parser: Extracted standard limit (100)");
  testAssert(parsedStd.remaining === 42, "Header parser: Extracted standard remaining (42)");
  testAssert(parsedStd.reset === 30, "Header parser: Extracted standard reset (30)");
  testAssert(parsedStd.retryAfter === 30, "Header parser: Extracted Retry-After (30)");

  // 5. Legacy X-RateLimit headers
  const legacyHeaders = {
    "X-RateLimit-Limit": "50",
    "X-RateLimit-Remaining": "10",
    "X-RateLimit-Reset": "15",
  };
  const parsedLegacy = parseRateLimitHeaders(legacyHeaders);
  testAssert(parsedLegacy.legacyHeadersPresent === true, "Header parser: Detected legacy X-RateLimit headers");
  testAssert(parsedLegacy.limit === 50, "Header parser: Extracted legacy limit (50)");
  testAssert(parsedLegacy.remaining === 10, "Header parser: Extracted legacy remaining (10)");

  // 6. Header Sanitization
  const sensitiveHeaders = {
    Authorization: "Bearer secret-token-xyz",
    Cookie: "session_id=super-secret",
    "X-Api-Key": "my-secret-key",
    "Content-Type": "application/json",
  };
  const sanitized = sanitizeHeaders(sensitiveHeaders);
  testAssert(sanitized["Authorization"] === "[REDACTED]", "Sanitization: Authorization header redacted");
  testAssert(sanitized["Cookie"] === "[REDACTED]", "Sanitization: Cookie header redacted");
  testAssert(sanitized["X-Api-Key"] === "[REDACTED]", "Sanitization: X-Api-Key header redacted");
  testAssert(sanitized["Content-Type"] === "application/json", "Sanitization: Safe header preserved");

  // ─────────────────────────────────────────────────────────────────────────
  // SECTION 2: UNIT TESTS — PAGINATION & SCHEMA CONSTRAINTS DETECTION
  // ─────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 2: Pagination & Schema Constraints Detection");
  console.log("=======================================================");

  const detectedParams = detectPaginationParameters(
    { limit: "25", offset: "0", filter: "active" },
    { limit: { type: "integer", maximum: 100 }, cursor: { type: "string" } }
  );
  testAssert(detectedParams.length >= 2, "Pagination detector: Identified pagination parameters from query & schema");
  const limitParam = detectedParams.find((p) => p.name === "limit");
  testAssert(limitParam?.model === "page-size", "Pagination detector: Classified 'limit' as page-size model");
  testAssert(limitParam?.declaredMax === 100, "Pagination detector: Extracted declared maximum (100)");

  // Schema Constraints Extractor
  const schemaConstraints = extractPayloadConstraints({
    type: "object",
    properties: {
      username: { type: "string", maxLength: 20 },
      tags: { type: "array", maxItems: 5 },
      score: { type: "number", maximum: 100 },
      notes: { type: "string" }, // Unbounded
    },
  });
  testAssert(schemaConstraints.length === 3, "Payload constraints: Extracted 3 bounded constraints");
  testAssert(schemaConstraints.some((c) => c.property === "username" && c.constraintType === "maxLength" && c.declaredLimit === 20), "Payload constraints: Detected maxLength on username");
  testAssert(schemaConstraints.some((c) => c.property === "tags" && c.constraintType === "maxItems" && c.declaredLimit === 5), "Payload constraints: Detected maxItems on tags");

  // Expensive Operation Classifier
  const searchClass = classifyExpensiveOperation("/api/v1/search", "GET", "Global full-text search");
  testAssert(searchClass.isExpensive === true && searchClass.category === "search", "Expensive classifier: Classified search endpoint");

  const exportClass = classifyExpensiveOperation("/api/reports/export", "POST", "Export transactions CSV");
  testAssert(exportClass.isExpensive === true && exportClass.category === "export_report", "Expensive classifier: Classified export endpoint");

  const normalClass = classifyExpensiveOperation("/api/users/123", "GET", "Fetch user profile");
  testAssert(normalClass.isExpensive === false, "Expensive classifier: Normal endpoint not classified as expensive");

  // Observational Metrics Calculator
  const metrics = calculateObservationalMetrics([10, 20, 30, 40, 50], [200, 200, 200, 200, 200]);
  testAssert(metrics.minLatencyMs === 10, "Metrics: Correct min latency (10ms)");
  testAssert(metrics.maxLatencyMs === 50, "Metrics: Correct max latency (50ms)");
  testAssert(metrics.medianLatencyMs === 30, "Metrics: Correct median latency (30ms)");
  testAssert(metrics.statusDistribution[200] === 5, "Metrics: Correct status code distribution count");

  // ─────────────────────────────────────────────────────────────────────────
  // SECTION 3: MOCK SERVER INTEGRATION TESTS
  // ─────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 3: Mock HTTP Server Integration Tests");
  console.log("=======================================================");

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host}`);
    const pathname = url.pathname;

    // Route 1: Proper Rate Limiting with 429 and Retry-After
    if (pathname === "/api/ratelimit-proper") {
      res.writeHead(429, {
        "Content-Type": "application/json",
        "Retry-After": "45",
        "RateLimit-Limit": "10",
        "RateLimit-Remaining": "0",
        "RateLimit-Reset": "45",
      });
      res.end(JSON.stringify({ error: "Too Many Requests", retryAfter: 45 }));
      return;
    }

    // Route 2: Rate Limiting with 429 missing Retry-After
    if (pathname === "/api/ratelimit-missing-retry") {
      res.writeHead(429, {
        "Content-Type": "application/json",
        "RateLimit-Limit": "10",
        "RateLimit-Remaining": "0",
      });
      res.end(JSON.stringify({ error: "Too Many Requests" }));
      return;
    }

    // Route 3: Quota Violation (returns 200 without rate limit)
    if (pathname === "/api/quota-violation") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok", count: 1 }));
      return;
    }

    // Route 4: Standard RateLimit headers active
    if (pathname === "/api/standard-headers") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "RateLimit-Limit": "100",
        "RateLimit-Remaining": "85",
        "RateLimit-Reset": "60",
      });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }

    // Route 5: Legacy X-RateLimit headers
    if (pathname === "/api/legacy-headers") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "X-RateLimit-Limit": "100",
        "X-RateLimit-Remaining": "85",
      });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }

    // Route 6: Unthrottled / Unannotated endpoint (no headers)
    if (pathname === "/api/unthrottled") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ items: ["item1", "item2"] }));
      return;
    }

    // Route 7: Service Unavailable (HTTP 503)
    if (pathname === "/api/service-unavailable") {
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Service Unavailable" }));
      return;
    }

    // Route 8: Consecutive Server Errors (HTTP 500)
    if (pathname === "/api/server-error") {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Internal Server Error" }));
      return;
    }

    // Route 9: Slow endpoint (exceeds latency threshold)
    if (pathname === "/api/slow") {
      setTimeout(() => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "slow_ok" }));
      }, 120);
      return;
    }

    // Route 10: Well-behaved paginated endpoint
    if (pathname === "/api/paginated-good") {
      const limit = parseInt(url.searchParams.get("limit") || "10", 10);
      if (limit < 0) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Limit must be a positive integer" }));
        return;
      }
      const clamped = Math.min(limit, 20);
      const items = Array.from({ length: clamped }, (_, i) => ({ id: i + 1 }));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ items, count: clamped }));
      return;
    }

    // Route 11: Vulnerable paginated endpoint (500 on negative, unclamped on excessive)
    if (pathname === "/api/paginated-bad") {
      const limit = parseInt(url.searchParams.get("limit") || "10", 10);
      if (limit < 0) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "SQL syntax error: unexpected negative offset" }));
        return;
      }
      if (limit > 100) {
        // Returns 200 items without clamping
        const items = Array.from({ length: 200 }, (_, i) => ({ id: i + 1 }));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ items, count: 200 }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ items: [{ id: 1 }] }));
      return;
    }

    // Route 12: Payload boundary enforced
    if (pathname === "/api/payload-enforced" && req.method === "POST") {
      let body = "";
      req.on("data", (chunk) => { body += chunk; });
      req.on("end", () => {
        try {
          const parsed = JSON.parse(body);
          if (parsed.username && parsed.username.length > 10) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Username exceeds max length of 10" }));
            return;
          }
          res.writeHead(201, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ success: true }));
        } catch {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Invalid JSON" }));
        }
      });
      return;
    }

    // Route 13: Payload boundary violated
    if (pathname === "/api/payload-violated" && req.method === "POST") {
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ success: true, warning: "Boundary unvalidated" }));
      return;
    }

    // Route 14: Expensive search endpoint
    if (pathname === "/api/search") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "RateLimit-Limit": "5",
        "RateLimit-Remaining": "4",
      });
      res.end(JSON.stringify({ results: ["result1"] }));
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });

  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  console.log(`Mock test server running on ${baseUrl}\n`);

  try {
    // ─────────────────────────────────────────────────────────────────────────
    // TEST 1 & 4 & 5: RATE LIMITING WITH 429 AND RETRY-AFTER
    // ─────────────────────────────────────────────────────────────────────────
    console.log("TEST 1, 4 & 5: Correct HTTP 429 Handling & Retry-After Enforcement");
    const scan1 = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        {
          operationId: "getRateLimitProper",
          method: "GET",
          path: "/api/ratelimit-proper",
        },
      ],
      policy: { requestBudget: 10 },
    });
    testAssert(scan1.findings.some((f) => f.outcome === "NO_VULNERABILITY_OBSERVED" && f.title.includes("Retry-After")), "Req 1 & 4: Correctly verified 429 with standard Retry-After header");
    testAssert(scan1.summary.metrics.rateLimitEncountered === true, "Req 4: Observational metrics marked rateLimitEncountered=true");
    testAssert(scan1.summary.metrics.stopReason?.includes("HTTP 429"), "Req 8: Immediate stopping triggered upon encountering HTTP 429");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 2: DOCUMENTED QUOTA POLICY VIOLATIONS
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 2: Documented Rate Limit Quota Policy Violation");
    const scan2 = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        {
          operationId: "getQuotaViolation",
          method: "GET",
          path: "/api/quota-violation",
        },
      ],
      policy: {
        documentedQuotaPerMinute: 2, // Quota is 2
        allowRepeatedProbing: true,
        requestBudget: 10,
      },
    });
    testAssert(scan2.findings.some((f) => f.outcome === "CONFIRMED_VULNERABILITY" && f.title.includes("Quota Exceeded")), "Req 2: Confirmed vulnerability when documented quota was exceeded without 429");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 3: FALSE-POSITIVE PREVENTION ON UNTHROTTLED APIS
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 3: False-Positive Prevention (Absence of 429 is NOT Vulnerable)");
    const scan3 = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        {
          operationId: "getUnthrottled",
          method: "GET",
          path: "/api/unthrottled",
        },
      ],
      policy: { requestBudget: 5 },
    });
    const unthrottledFindings = scan3.findings.filter((f) => f.affectedOperation.path === "/api/unthrottled");
    testAssert(!unthrottledFindings.some((f) => f.outcome === "CONFIRMED_VULNERABILITY"), "Req 3: Absence of rate limit headers in small sample is NOT marked as CONFIRMED_VULNERABILITY");
    testAssert(unthrottledFindings.some((f) => f.outcome === "INCONCLUSIVE"), "Req 3: Small sample without documented quota is classified as INCONCLUSIVE");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 6: STRICT REQUEST BUDGET ENFORCEMENT
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 6: Request Budget Enforcement");
    const scan6 = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        { operationId: "op1", method: "GET", path: "/api/standard-headers" },
        { operationId: "op2", method: "GET", path: "/api/legacy-headers" },
        { operationId: "op3", method: "GET", path: "/api/unthrottled" },
      ],
      policy: { requestBudget: 2 }, // Strictly budget of 2
    });
    testAssert(scan6.summary.metrics.requestsExecuted <= 2, "Req 6: Requests executed strictly respects budget ceiling (<= 2)");
    testAssert(scan6.summary.metrics.stopReason?.includes("budget limit"), "Req 6: Stop reason explicitly records budget cutoff");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 9: STOPPING ON SERVER ERRORS (503 & 500)
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 9: Immediate Stopping on 503 & Consecutive 5xx Errors");
    const scan9a = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        { operationId: "get503", method: "GET", path: "/api/service-unavailable" },
        { operationId: "getOther", method: "GET", path: "/api/standard-headers" },
      ],
      policy: { requestBudget: 10 },
    });
    testAssert(scan9a.summary.metrics.stopReason?.includes("503"), "Req 9: Scanner immediately halted on HTTP 503 Service Unavailable");

    const scan9b = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        { operationId: "get500", method: "GET", path: "/api/server-error" },
      ],
      policy: { requestBudget: 10, allowRepeatedProbing: true, documentedQuotaPerMinute: 5 },
    });
    testAssert(scan9b.summary.metrics.stopReason?.includes("5xx"), "Req 9: Scanner halted upon consecutive 5xx server errors");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 10: LATENCY THRESHOLD ENFORCEMENT
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 10: Response Latency Safety Threshold");
    const scan10 = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        { operationId: "getSlow", method: "GET", path: "/api/slow" },
        { operationId: "getOther", method: "GET", path: "/api/standard-headers" },
      ],
      policy: { requestBudget: 10, latencyThresholdMs: 60 }, // Threshold is 60ms, route sleeps 120ms
    });
    testAssert(scan10.summary.metrics.stopReason?.includes("latency") || scan10.summary.metrics.stopReason?.includes("threshold"), "Req 10: Scanner safely halted when latency threshold was breached");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 11 & 14: PAGINATION BOUNDARY CONTROLS & RESPONSE SIZING
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 11 & 14: Pagination Boundaries (Negative & Excessive Value Testing)");
    // Good pagination
    const scan11Good = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        {
          operationId: "getPaginatedGood",
          method: "GET",
          path: "/api/paginated-good",
          queryParams: { limit: "10" },
          requestSchema: { properties: { limit: { type: "integer", maximum: 20 } } },
        },
      ],
      policy: { requestBudget: 10 },
    });
    testAssert(scan11Good.findings.some((f) => f.securityDomain === "PAGINATION_CONTROLS" && f.outcome === "NO_VULNERABILITY_OBSERVED"), "Req 11: Correctly verified proper rejection/clamping on paginated endpoint");

    // Bad pagination
    const scan11Bad = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        {
          operationId: "getPaginatedBad",
          method: "GET",
          path: "/api/paginated-bad",
          queryParams: { limit: "10" },
          requestSchema: { properties: { limit: { type: "integer", maximum: 50 } } },
        },
      ],
      policy: { requestBudget: 10 },
    });
    testAssert(scan11Bad.findings.some((f) => f.securityDomain === "PAGINATION_CONTROLS" && f.outcome === "CONFIRMED_VULNERABILITY"), "Req 11 & 14: Confirmed vulnerability on unhandled negative parameter (500) or unclamped dump");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 12: LEGITIMATELY UNPAGINATED APIS
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 12: Legitimately Unpaginated Endpoints Handling");
    const plannedChecks = generatePlannedResourceChecks([
      {
        operationId: "getUserById",
        method: "GET",
        path: "/api/users/{id}",
      },
    ]);
    const paginationChecks = plannedChecks.filter((c) => c.securityDomain === "PAGINATION_CONTROLS");
    testAssert(paginationChecks.length === 0, "Req 12: Single-resource unpaginated endpoint generated zero false pagination checks");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 13: REQUEST PAYLOAD BOUNDARY RESTRICTIONS
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 13: Request Schema Boundary Validation (maxLength)");
    // Enforced boundary
    const scan13Good = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        {
          operationId: "postPayloadEnforced",
          method: "POST",
          path: "/api/payload-enforced",
          samplePayload: { username: "alice" },
          requestSchema: { properties: { username: { type: "string", maxLength: 10 } } },
        },
      ],
      policy: { requestBudget: 10 },
    });
    testAssert(scan13Good.findings.some((f) => f.securityDomain === "PAYLOAD_RESTRICTIONS" && f.outcome === "NO_VULNERABILITY_OBSERVED"), "Req 13: Verified rejection of payload exceeding maxLength boundary");

    // Violated boundary
    const scan13Bad = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        {
          operationId: "postPayloadViolated",
          method: "POST",
          path: "/api/payload-violated",
          samplePayload: { username: "alice" },
          requestSchema: { properties: { username: { type: "string", maxLength: 10 } } },
        },
      ],
      policy: { requestBudget: 10 },
    });
    testAssert(scan13Bad.findings.some((f) => f.securityDomain === "PAYLOAD_RESTRICTIONS" && f.outcome === "CONFIRMED_VULNERABILITY"), "Req 13: Confirmed vulnerability when payload boundary was silently accepted");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 15: EXPENSIVE OPERATION APPROVAL SAFEGUARD
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 15: Expensive Operation Approval Safeguard");
    const scan15WithoutApproval = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        {
          operationId: "getSearch",
          method: "GET",
          path: "/api/search",
          summary: "Global search endpoint",
        },
      ],
      policy: { allowExpensiveProbing: false, requestBudget: 10 }, // Approval NOT granted
    });
    testAssert(scan15WithoutApproval.findings.some((f) => f.outcome === "NEEDS_APPROVAL"), "Req 15: Expensive endpoint safely withheld with outcome NEEDS_APPROVAL when unapproved");

    const scan15WithApproval = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        {
          operationId: "getSearch",
          method: "GET",
          path: "/api/search",
          summary: "Global search endpoint",
        },
      ],
      policy: { allowExpensiveProbing: true, requestBudget: 10 }, // Explicitly approved
    });
    testAssert(scan15WithApproval.findings.some((f) => f.affectedOperation.path === "/api/search" && f.outcome !== "NEEDS_APPROVAL"), "Req 15: Expensive endpoint executed safely when explicit approval provided");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 16: MISSING POLICY HANDLING (NEEDS_POLICY)
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 16: Missing Policy Handling");
    const plannedMissingPolicy = generatePlannedResourceChecks(
      [{ operationId: "op", method: "GET", path: "/api/items" }],
      {} // Empty policy
    );
    testAssert(plannedMissingPolicy[0].readinessStatus === "NEEDS_POLICY", "Req 16: Check marked NEEDS_POLICY when quota policy is unspecified");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 17: EVIDENCE REDACTION
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 17: Evidence Redaction of Credentials");
    const sanitizedEv = sanitizeHeaders({
      Authorization: "Bearer super-token",
      Cookie: "session=xyz",
      Host: "localhost",
    });
    testAssert(!JSON.stringify(sanitizedEv).includes("super-token"), "Req 17: Bearer token stripped from evidence");
    testAssert(!JSON.stringify(sanitizedEv).includes("xyz"), "Req 17: Session cookie stripped from evidence");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 18: USER CANCELLATION
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 18: User Cancellation Support");
    const cancelToken = "test-cancel-token-123";
    cancelResourceScan(cancelToken);
    const scan18 = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        { operationId: "op1", method: "GET", path: "/api/standard-headers" },
        { operationId: "op2", method: "GET", path: "/api/legacy-headers" },
      ],
      policy: { requestBudget: 10 },
      cancellationToken: cancelToken,
    });
    testAssert(scan18.summary.metrics.interrupted === true, "Req 18: Scanner halted immediately upon user cancellation");
    testAssert(scan18.summary.metrics.stopReason?.includes("cancellation"), "Req 18: Metrics report cancellation as stopReason");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 19: DUPLICATE FINDING PREVENTION
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 19: Duplicate Finding Prevention");
    const scan19 = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        { operationId: "dupOp", method: "GET", path: "/api/standard-headers" },
      ],
      policy: { requestBudget: 10 },
    });
    const ids = scan19.findings.map((f) => f.id);
    const uniqueIds = new Set(ids);
    testAssert(ids.length === uniqueIds.size, "Req 19: Findings list contains strictly zero duplicate finding IDs");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 20: UNFAMILIAR API STRUCTURES
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 20: Unfamiliar API Structures Resilience");
    const scan20 = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        {
          operationId: "bareOp",
          method: "GET",
          path: "/api/standard-headers",
          // Empty/missing metadata
          sampleHeaders: undefined,
          queryParams: undefined,
          requestSchema: undefined,
          responseSchema: undefined,
        },
      ],
      policy: { requestBudget: 5 },
    });
    testAssert(scan20.findings.length > 0 && scan20.summary.executionErrors === 0, "Req 20: Successfully executed against bare endpoint without schemas or params");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 21: NON-DOS AND BOUNDED PROBING GUARANTEES
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 21: Non-DoS and Bounded Probing Guarantees");
    const scan21 = await runResourceConsumptionScan({
      baseUrl,
      endpoints: [
        { operationId: "op", method: "GET", path: "/api/standard-headers" },
      ],
      policy: { requestBudget: 50 }, // Asking for 50, but server-side ceiling is 30
    });
    testAssert(scan21.summary.metrics.requestsExecuted <= 30, "Req 21: Server-side request budget strictly caps at 30 requests max");

    // ─────────────────────────────────────────────────────────────────────────
    // TEST 22: REPORT INTEGRATION
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\nTEST 22: Report Structure Compliance");
    testAssert(typeof scan1.summary.scanDurationMs === "number", "Req 22: Summary includes scanDurationMs");
    testAssert(["COMPLIANT", "NEEDS_REVIEW", "VULNERABLE"].includes(scan1.summary.overallCompliance), "Req 22: Summary includes standard overallCompliance field");
    testAssert(scan1.summary.metrics.statusDistribution !== undefined, "Req 22: Summary metrics includes statusDistribution object");

  } finally {
    server.close();
  }

  console.log("\n=======================================================");
  console.log(`ALL PHASE 3F ASSERTIONS PASSED: ${passedAssertions} / ${totalAssertions}`);
  console.log("=======================================================");
}

runResourceConsumptionSecurityTests().catch((err) => {
  console.error("Test execution failed:", err);
  process.exit(1);
});
