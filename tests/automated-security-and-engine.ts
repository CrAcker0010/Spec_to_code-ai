/**
 * API Forge — Automated Test Engine & Security Verification Suite
 *
 * Covers STEP 8 requirements:
 * 1. Input validation
 * 2. Status assertions (PASS vs FAIL)
 * 3. JSON path & operator assertions (equals, notEquals, contains, exists, type, etc.)
 * 4. Timeout handling & socket cancellation
 * 5. Invalid URLs & embedded credentials rejection
 * 6. SSRF defense layer (IPv4/IPv6 private ranges, loopback, cloud metadata, IPv4-mapped IPv6)
 * 7. Redirect behavior & redirect hop re-validation
 * 8. Request & response size boundaries
 * 9. Sensitive header redaction
 */

import http from "node:http";
import { TestCaseSchema } from "../src/lib/tester/types";
import { evaluateRule, evaluateAssertions, getByPath } from "../src/lib/tester/assertions";
import {
  isRestrictedIp,
  isRestrictedIpv4,
  isRestrictedIpv6,
  validateTargetUrl,
  sanitizeRequestHeaders,
  redactSensitiveHeaders,
} from "../src/lib/tester/security";
import { executeSecureRequest, type TransportResponse } from "../src/lib/tester/transport";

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

async function runUnitTests() {
  console.log("\n=======================================================");
  console.log("SECTION 1: Input Validation & Schema Integrity");
  console.log("=======================================================");

  // 1. Valid test case
  const validCase = TestCaseSchema.safeParse({
    id: "test-1",
    name: "Valid Test",
    method: "GET",
    endpoint: "/health",
    expectedStatus: 200,
  });
  assert(validCase.success, "Valid TestCase schema passes validation");

  // 2. Invalid method
  const invalidMethod = TestCaseSchema.safeParse({
    id: "test-2",
    name: "Invalid Method Test",
    method: "PROPFIND",
    endpoint: "/items",
  });
  assert(!invalidMethod.success, "Invalid HTTP method is rejected by Zod schema");

  // 3. Out-of-bounds HTTP status
  const invalidStatus = TestCaseSchema.safeParse({
    id: "test-3",
    name: "Invalid Status Test",
    method: "GET",
    endpoint: "/items",
    expectedStatus: 999,
  });
  assert(!invalidStatus.success, "HTTP status 999 is rejected (must be 100-599)");

  console.log("\n=======================================================");
  console.log("SECTION 2: JSON Path Extraction & Assertion Engine");
  console.log("=======================================================");

  const sampleObj = {
    title: "Clean Code",
    count: 42,
    active: true,
    tags: ["programming", "architecture"],
    author: {
      name: "Uncle Bob",
      details: { verified: true },
    },
    items: [
      { id: "item-1", score: 95 },
      { id: "item-2", score: 88 },
    ],
  };

  assert(getByPath(sampleObj, "title") === "Clean Code", "getByPath: extracts top-level property");
  assert(getByPath(sampleObj, "author.name") === "Uncle Bob", "getByPath: extracts nested property");
  assert(getByPath(sampleObj, "author.details.verified") === true, "getByPath: extracts deep nested property");
  assert(getByPath(sampleObj, "items.0.id") === "item-1", "getByPath: extracts array element property");
  assert(getByPath(sampleObj, "tags.length") === 2, "getByPath: extracts array length");
  assert(getByPath(sampleObj, "nonexistent.field") === undefined, "getByPath: missing path returns undefined safely");

  // Assertion operators
  const mockTransportRes: TransportResponse = {
    statusCode: 200,
    statusMessage: "OK",
    headers: { "content-type": "application/json", "x-custom": "api-forge" },
    rawBody: JSON.stringify(sampleObj),
    jsonBody: sampleObj,
    durationMs: 45,
    preview: { headers: {}, bodySnippet: "", sizeBytes: 100, isJson: true },
    redirectsFollowed: 0,
    finalUrl: "http://example.com/api",
  };

  // Rule: equals
  const eqRule = evaluateRule({ type: "jsonField", field: "title", operator: "equals", expected: "Clean Code" }, mockTransportRes);
  assert(eqRule.passed, "Operator 'equals': matches string");

  // Rule: notEquals
  const neRule = evaluateRule({ type: "jsonField", field: "count", operator: "notEquals", expected: 99 }, mockTransportRes);
  assert(neRule.passed, "Operator 'notEquals': confirms values differ");

  // Rule: contains
  const contRule = evaluateRule({ type: "jsonField", field: "tags", operator: "contains", expected: "architecture" }, mockTransportRes);
  assert(contRule.passed, "Operator 'contains': detects item in array");

  // Rule: exists & notExists
  const exRule = evaluateRule({ type: "jsonField", field: "author.name", operator: "exists" }, mockTransportRes);
  assert(exRule.passed, "Operator 'exists': confirms field presence");

  const notExRule = evaluateRule({ type: "jsonField", field: "missingField", operator: "notExists" }, mockTransportRes);
  assert(notExRule.passed, "Operator 'notExists': confirms absence");

  // Rule: greaterThan & lessThan
  const gtRule = evaluateRule({ type: "jsonField", field: "count", operator: "greaterThan", expected: 40 }, mockTransportRes);
  assert(gtRule.passed, "Operator 'greaterThan': 42 > 40");

  const ltRule = evaluateRule({ type: "responseTime", operator: "lessThan", expected: 100 }, mockTransportRes);
  assert(ltRule.passed, "Operator 'lessThan': responseTime 45 < 100");

  // Rule: type
  const typeRule = evaluateRule({ type: "jsonField", field: "tags", operator: "type", expected: "array" }, mockTransportRes);
  assert(typeRule.passed, "Operator 'type': verifies array type");

  // Overall status evaluation
  const passEval = evaluateAssertions(200, [{ type: "jsonField", field: "title", operator: "equals", expected: "Clean Code" }], mockTransportRes);
  assert(passEval.status === "PASS", "evaluateAssertions: returns PASS when status and all rules match");

  const failEval = evaluateAssertions(200, [{ type: "jsonField", field: "title", operator: "equals", expected: "Wrong Title" }], mockTransportRes);
  assert(failEval.status === "FAIL", "evaluateAssertions: returns FAIL when any rule fails");

  const statusMismatchEval = evaluateAssertions(201, [], mockTransportRes);
  assert(statusMismatchEval.status === "FAIL", "evaluateAssertions: returns FAIL on expected status mismatch (201 != 200)");

  console.log("\n=======================================================");
  console.log("SECTION 3: Security & SSRF Protection");
  console.log("=======================================================");

  // IPv4 range checks
  assert(isRestrictedIpv4("127.0.0.1"), "SSRF: 127.0.0.1 is restricted (loopback)");
  assert(isRestrictedIpv4("127.255.255.254"), "SSRF: 127.x.x.x block is restricted");
  assert(isRestrictedIpv4("169.254.169.254"), "SSRF: 169.254.169.254 is restricted (cloud metadata / link-local)");
  assert(isRestrictedIpv4("10.0.0.1"), "SSRF: 10.0.0.1 is restricted (RFC 1918)");
  assert(isRestrictedIpv4("172.16.50.1"), "SSRF: 172.16.0.0/12 is restricted (RFC 1918)");
  assert(isRestrictedIpv4("192.168.1.1"), "SSRF: 192.168.0.0/16 is restricted (RFC 1918)");
  assert(isRestrictedIpv4("0.0.0.0"), "SSRF: 0.0.0.0 is restricted");
  assert(!isRestrictedIpv4("8.8.8.8"), "SSRF: 8.8.8.8 (Google DNS) is public / allowed");
  assert(!isRestrictedIpv4("93.184.216.34"), "SSRF: 93.184.216.34 (example.com) is public / allowed");

  // IPv6 range checks
  assert(isRestrictedIpv6("::1"), "SSRF: ::1 is restricted (IPv6 loopback)");
  assert(isRestrictedIpv6("::"), "SSRF: :: is restricted (IPv6 unspecified)");
  assert(isRestrictedIpv6("::ffff:127.0.0.1"), "SSRF: ::ffff:127.0.0.1 is restricted (IPv4-mapped loopback)");
  assert(isRestrictedIpv6("::ffff:169.254.169.254"), "SSRF: ::ffff:169.254.169.254 is restricted (IPv4-mapped metadata)");
  assert(isRestrictedIpv6("fc00::1"), "SSRF: fc00::1 is restricted (Unique Local)");
  assert(isRestrictedIpv6("fe80::1"), "SSRF: fe80::1 is restricted (Link-Local)");

  // URL protocol checks
  const ftpCheck = await validateTargetUrl("ftp://example.com/file");
  assert(!ftpCheck.valid && Boolean(ftpCheck.error?.includes("Protocol")), "SSRF: Rejects non-HTTP(S) protocols (ftp://)");

  const fileCheck = await validateTargetUrl("file:///etc/passwd");
  assert(!fileCheck.valid && Boolean(fileCheck.error?.includes("Protocol")), "SSRF: Rejects file:// protocol");

  // Embedded credentials check
  const credsCheck = await validateTargetUrl("http://admin:secret@example.com/api");
  assert(!credsCheck.valid && Boolean(credsCheck.error?.includes("embedded credentials")), "SSRF: Rejects URLs with embedded credentials (user:pass@)");

  // Public mode simulation (ensuring localhost is blocked when local testing is disabled)
  process.env.ALLOW_LOCAL_TESTING = "false";
  const blockedLocalCheck = await validateTargetUrl("http://localhost:3001/books");
  assert(!blockedLocalCheck.valid && Boolean(blockedLocalCheck.error?.includes("disabled in public mode")), "SSRF: Rejects localhost when local testing is disabled");

  const blockedMetaCheck = await validateTargetUrl("http://169.254.169.254/latest/meta-data/");
  assert(!blockedMetaCheck.valid, "SSRF: Rejects cloud metadata 169.254.169.254 in URL check");

  // Restore local testing permission for fixture server tests
  process.env.ALLOW_LOCAL_TESTING = "true";
  const allowedLocalCheck = await validateTargetUrl("http://localhost:3001/health");
  assert(allowedLocalCheck.valid, "SSRF: Permits localhost when ALLOW_LOCAL_TESTING=true in dev mode");

  // Header sanitization & redaction
  const dirtyHeaders = {
    Host: "evil-host.com",
    Connection: "close",
    "Content-Type": "application/json",
    Authorization: "Bearer secret-token-xyz-12345",
    "X-Api-Key": "super-confidential-key",
    "X-Valid-Header": "harmless",
  };

  const sanitized = sanitizeRequestHeaders(dirtyHeaders);
  assert(sanitized["Host"] === undefined && sanitized["host"] === undefined, "Header safety: Strips prohibited Host header override");
  assert(sanitized["Connection"] === undefined, "Header safety: Strips hop-by-hop Connection header");
  assert(sanitized["Content-Type"] === "application/json", "Header safety: Preserves safe Content-Type header");

  const redacted = redactSensitiveHeaders(dirtyHeaders);
  assert(redacted["Authorization"] === "Bearer [REDACTED]", "Header redaction: Redacts Authorization Bearer token");
  assert(redacted["X-Api-Key"] === "[REDACTED]", "Header redaction: Redacts API key header");
  assert(redacted["X-Valid-Header"] === "harmless", "Header redaction: Leaves non-sensitive headers untouched");
}

async function runFixtureServerTests() {
  console.log("\n=======================================================");
  console.log("SECTION 4: Controlled Local Fixture Server Tests");
  console.log("=======================================================");

  // Create a controlled HTTP fixture server
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host}`);

    if (url.pathname === "/echo") {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ method: req.method, body: body ? JSON.parse(body) : null, ok: true }));
      });
      return;
    }

    if (url.pathname === "/slow") {
      // Intentionally delays response for 2000ms
      setTimeout(() => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ delayed: true }));
      }, 1500);
      return;
    }

    if (url.pathname === "/redirect-1") {
      res.writeHead(302, { Location: "/redirect-final" });
      res.end();
      return;
    }

    if (url.pathname === "/redirect-final") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ redirected: true, steps: 1 }));
      return;
    }

    if (url.pathname === "/redirect-to-ssrf") {
      // Malicious redirect attempting to bounce client to metadata service
      res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
      res.end();
      return;
    }

    if (url.pathname === "/huge") {
      // Returns 3MB of data (exceeds default 2MB cap)
      res.writeHead(200, { "Content-Type": "text/plain" });
      const chunk = "X".repeat(64 * 1024); // 64KB chunk
      for (let i = 0; i < 48; i++) {
        res.write(chunk);
      }
      res.end();
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });

  await new Promise<void>((resolve) => server.listen(3456, "127.0.0.1", resolve));
  const fixtureBase = "http://127.0.0.1:3456";

  try {
    // 1. Basic POST and Echo check
    const echoRes = await executeSecureRequest({
      method: "POST",
      url: `${fixtureBase}/echo`,
      body: { message: "api-forge-test", num: 100 },
    });
    assert(echoRes.statusCode === 200, "Fixture: POST request returns 200");
    assert((echoRes.jsonBody as any)?.body?.message === "api-forge-test", "Fixture: Request body received and parsed correctly");

    // 2. Timeout handling test
    let timeoutCaught = false;
    try {
      await executeSecureRequest({
        method: "GET",
        url: `${fixtureBase}/slow`,
        timeoutMs: 500, // Timeout is 500ms, server takes 1500ms
      });
    } catch (err) {
      timeoutCaught = true;
      assert(err instanceof Error && err.message.includes("timed out"), "Fixture: Enforces request timeout and tears down socket");
    }
    assert(timeoutCaught, "Fixture: Timed out request throws error cleanly");

    // 3. Safe redirect handling
    const redirectRes = await executeSecureRequest({
      method: "GET",
      url: `${fixtureBase}/redirect-1`,
      maxRedirects: 3,
    });
    assert(redirectRes.statusCode === 200, "Fixture: Follows valid internal redirect");
    assert((redirectRes.jsonBody as any)?.redirected === true, "Fixture: Destination response collected after redirect");
    assert(redirectRes.redirectsFollowed === 1, "Fixture: Correct redirect hop count recorded");

    // 4. SSRF redirect bounce protection
    let ssrfRedirectBlocked = false;
    try {
      await executeSecureRequest({
        method: "GET",
        url: `${fixtureBase}/redirect-to-ssrf`,
      });
    } catch (err) {
      ssrfRedirectBlocked = true;
      assert(err instanceof Error && err.message.includes("SSRF Block"), "Fixture: Detects and blocks redirect destination attempting SSRF");
    }
    assert(ssrfRedirectBlocked, "Fixture: Malicious redirect to 169.254.169.254 was intercepted and aborted");

    // 5. Response size cap enforcement
    let sizeCapTriggered = false;
    try {
      await executeSecureRequest({
        method: "GET",
        url: `${fixtureBase}/huge`,
        maxResponseSizeBytes: 512 * 1024, // 512KB cap for testing
      });
    } catch (err) {
      sizeCapTriggered = true;
      assert(err instanceof Error && err.message.includes("exceeded maximum size"), "Fixture: Enforces response size cap and kills connection");
    }
    assert(sizeCapTriggered, "Fixture: Oversized response (>512KB) aborted safely");

  } finally {
    server.close();
  }
}

async function main() {
  try {
    await runUnitTests();
    await runFixtureServerTests();

    console.log("\n=======================================================");
    console.log(`AUTOMATED TESTS COMPLETE: ${passedCount} PASSED, ${failedCount} FAILED`);
    console.log("=======================================================");

    if (failedCount > 0) {
      process.exit(1);
    }
  } catch (err) {
    console.error("Test execution threw uncaught error:", err);
    process.exit(1);
  }
}

main();
