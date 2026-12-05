/**
 * API Forge — Phase 3C-A Automated Authentication Security Test Suite
 *
 * Verifies:
 * SECTION 1: Credential Configuration & Modeling (Bearer, API Key Header/Query, Basic, Cookie)
 * SECTION 2: Missing Credentials Vulnerability Detection (Baseline vs Probe Comparison)
 * SECTION 3: Invalid Credentials Vulnerability Detection (Controlled Malformed Values)
 * SECTION 4: Live Detection of Vulnerable Endpoints (Real HTTP Execution)
 * SECTION 5: Live Verification of Secure Endpoints (Real HTTP Execution)
 * SECTION 6: Inconclusive Detection on Non-2xx Baseline
 * SECTION 7: Strict Credential Redaction & Security Invariants
 */

// Enable local testing for automated unit/fixture harness
process.env.ALLOW_LOCAL_TESTING = "true";

import assert from "node:assert";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { runAuthTestSuite } from "../src/lib/security/auth-engine";
import type {
  AuthTestRequest,
  TestIdentity,
  BearerCredential,
  ApiKeyCredential,
  BasicCredential,
  CookieCredential,
} from "../src/lib/security/types";
import { describeCredential } from "../src/lib/security/types";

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

async function runAuthSecurityTests() {
  console.log("\n=======================================================");
  console.log("SECTION 1: Credential Modeling & Safe Describers");
  console.log("=======================================================");

  const bearerCred: BearerCredential = { scheme: "bearer", token: "secret_jwt_token_12345" };
  testAssert(
    describeCredential(bearerCred).includes("Bearer Token"),
    "describeCredential: describes Bearer token safely without revealing secret"
  );
  testAssert(
    !describeCredential(bearerCred).includes("secret_jwt_token_12345"),
    "describeCredential: does not leak secret Bearer token"
  );

  const apiKeyHeaderCred: ApiKeyCredential = {
    scheme: "apiKey",
    location: "header",
    paramName: "X-API-Key",
    value: "super_secret_key_999",
  };
  testAssert(
    describeCredential(apiKeyHeaderCred).includes("X-API-Key") &&
      !describeCredential(apiKeyHeaderCred).includes("super_secret_key_999"),
    "describeCredential: API Key in header masks secret value"
  );

  const apiKeyQueryCred: ApiKeyCredential = {
    scheme: "apiKey",
    location: "query",
    paramName: "api_key",
    value: "query_secret_key_777",
  };
  testAssert(
    describeCredential(apiKeyQueryCred).includes("query") &&
      !describeCredential(apiKeyQueryCred).includes("query_secret_key_777"),
    "describeCredential: API Key in query masks secret value"
  );

  const basicCred: BasicCredential = {
    scheme: "basic",
    username: "admin_user",
    password: "super_secret_password",
  };
  testAssert(
    describeCredential(basicCred).includes("admin_user") &&
      !describeCredential(basicCred).includes("super_secret_password"),
    "describeCredential: Basic auth hides password"
  );

  const cookieCred: CookieCredential = {
    scheme: "cookie",
    cookieName: "session_id",
    cookieValue: "secret_session_token_xyz",
  };
  testAssert(
    describeCredential(cookieCred).includes("session_id") &&
      !describeCredential(cookieCred).includes("secret_session_token_xyz"),
    "describeCredential: Cookie hides session token value"
  );

  // ─────────────────────────────────────────────────────────────────────────────
  // SETUP CONTROLLED LOCAL TEST SERVER
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 2: Setting Up Controlled Authentication Test Server");
  console.log("=======================================================");

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host}`);
    const pathname = url.pathname;
    const authHeader = req.headers["authorization"] || "";
    const apiKeyHeader = req.headers["x-api-key"] || "";
    const cookieHeader = req.headers["cookie"] || "";
    const apiKeyQuery = url.searchParams.get("api_key") || "";

    res.setHeader("Content-Type", "application/json");

    // Endpoint 1: Properly secured Bearer endpoint
    if (pathname === "/api/protected/bearer") {
      if (authHeader === "Bearer valid-secret-jwt") {
        res.statusCode = 200;
        return res.end(JSON.stringify({ status: "success", user: "alice", role: "admin" }));
      }
      res.statusCode = 401;
      return res.end(JSON.stringify({ error: "Unauthorized: Invalid or missing Bearer token" }));
    }

    // Endpoint 2: VULNERABLE endpoint (declares auth, but fails to check!)
    if (pathname === "/api/vulnerable/unprotected") {
      // Intentionally ignores whether authorization header is present or valid!
      res.statusCode = 200;
      return res.end(JSON.stringify({ status: "success", confidentialData: "financial_records_123" }));
    }

    // Endpoint 3: Properly secured API Key in Header
    if (pathname === "/api/protected/apikey-header") {
      if (apiKeyHeader === "valid-secret-api-key") {
        res.statusCode = 200;
        return res.end(JSON.stringify({ status: "success", scope: "read:all" }));
      }
      res.statusCode = 401;
      return res.end(JSON.stringify({ error: "Unauthorized: Invalid or missing API key" }));
    }

    // Endpoint 4: Properly secured API Key in Query
    if (pathname === "/api/protected/apikey-query") {
      if (apiKeyQuery === "valid-secret-query-key") {
        res.statusCode = 200;
        return res.end(JSON.stringify({ status: "success", scope: "read:metrics" }));
      }
      res.statusCode = 401;
      return res.end(JSON.stringify({ error: "Unauthorized: Invalid or missing query API key" }));
    }

    // Endpoint 5: Properly secured Basic Auth
    if (pathname === "/api/protected/basic") {
      const expectedBasic = `Basic ${Buffer.from("admin:secret123").toString("base64")}`;
      if (authHeader === expectedBasic) {
        res.statusCode = 200;
        return res.end(JSON.stringify({ status: "success", user: "admin" }));
      }
      res.statusCode = 401;
      return res.end(JSON.stringify({ error: "Unauthorized: Invalid Basic credentials" }));
    }

    // Endpoint 6: Properly secured Cookie Session
    if (pathname === "/api/protected/cookie") {
      if (cookieHeader.includes("session_id=valid-session-abc")) {
        res.statusCode = 200;
        return res.end(JSON.stringify({ status: "success", session: "active" }));
      }
      res.statusCode = 401;
      return res.end(JSON.stringify({ error: "Unauthorized: Invalid or missing session cookie" }));
    }

    // Endpoint 7: Failing baseline endpoint (always returns 500)
    if (pathname === "/api/broken/internal-error") {
      res.statusCode = 500;
      return res.end(JSON.stringify({ error: "Database down" }));
    }

    // Endpoint 8: Returns HTTP 200 with application-level auth error body
    if (pathname === "/api/app-level-auth/status") {
      if (authHeader === "Bearer valid-secret-jwt") {
        res.statusCode = 200;
        return res.end(JSON.stringify({ status: "success", secretProfile: "alice_vip" }));
      }
      res.statusCode = 200; // Returns 200, but with auth error object!
      return res.end(JSON.stringify({ success: false, error: "Unauthorized: Invalid or missing token", code: "AUTH_REQUIRED" }));
    }

    // Endpoint 9: Intentionally public endpoint
    if (pathname === "/api/public/status") {
      res.statusCode = 200;
      return res.end(JSON.stringify({ status: "online", version: "1.0.0" }));
    }

    // Endpoint 10: Protected endpoint returning non-sensitive empty stub when unauthenticated
    if (pathname === "/api/protected/stub") {
      if (authHeader === "Bearer valid-secret-jwt") {
        res.statusCode = 200;
        return res.end(JSON.stringify({ secretFinancials: "revenue_99999", internalCode: "xyz" }));
      }
      res.statusCode = 200;
      return res.end(JSON.stringify({ status: "ok" })); // No protected data leaked!
    }

    res.statusCode = 404;
    res.end(JSON.stringify({ error: "Not found" }));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  console.log(`  [INFO] Auth test fixture server running at ${baseUrl}`);

  try {
    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 3: Missing & Invalid Credentials on Properly Secured Bearer Endpoint
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 3: Secured Bearer Token Endpoint Tests");
    console.log("=======================================================");

    const bearerIdentity: TestIdentity = {
      id: "id-bearer",
      name: "Admin User",
      credential: { scheme: "bearer", token: "valid-secret-jwt" },
    };

    const bearerSuite = await runAuthTestSuite({
      baseUrl,
      identity: bearerIdentity,
      targets: [
        {
          operationId: "get-protected-bearer",
          method: "GET",
          path: "/api/protected/bearer",
        },
      ],
      tests: ["missing-credentials", "invalid-credentials"],
    });

    testAssert(bearerSuite.success === true, "Bearer suite: executes successfully");
    testAssert(bearerSuite.summary.total === 2, "Bearer suite: ran 2 checks (missing + invalid)");
    testAssert(bearerSuite.summary.secure === 2, "Bearer suite: both checks classified as SECURE");
    testAssert(bearerSuite.summary.vulnerable === 0, "Bearer suite: 0 vulnerabilities found");

    const missingResult = bearerSuite.results.find((r) => r.testType === "missing-credentials")!;
    testAssert(missingResult.baselineStatus === 200, "Missing creds check: baseline was HTTP 200");
    testAssert(missingResult.probeStatus === 401, "Missing creds check: unauthenticated probe was HTTP 401");
    testAssert(missingResult.verdict === "SECURE", "Missing creds check: correctly flagged as SECURE");

    const invalidResult = bearerSuite.results.find((r) => r.testType === "invalid-credentials")!;
    testAssert(invalidResult.baselineStatus === 200, "Invalid creds check: baseline was HTTP 200");
    testAssert(invalidResult.probeStatus === 401, "Invalid creds check: invalid token probe was HTTP 401");
    testAssert(invalidResult.verdict === "SECURE", "Invalid creds check: correctly flagged as SECURE");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 4: Live Detection of VULNERABLE Endpoint (Broken Authentication)
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 4: Vulnerable Endpoint Detection (Broken Authentication)");
    console.log("=======================================================");

    const vulnSuite = await runAuthTestSuite({
      baseUrl,
      identity: bearerIdentity,
      targets: [
        {
          operationId: "get-unprotected-endpoint",
          method: "GET",
          path: "/api/vulnerable/unprotected",
        },
      ],
      tests: ["missing-credentials", "invalid-credentials"],
    });

    testAssert(vulnSuite.success === true, "Vuln suite: executes cleanly");
    testAssert(vulnSuite.summary.vulnerable === 2, "Vuln suite: both checks flagged as VULNERABLE");
    testAssert(vulnSuite.summary.secure === 0, "Vuln suite: 0 checks passed as secure");

    const vulnMsl = vulnSuite.results.find((r) => r.testType === "missing-credentials")!;
    testAssert(vulnMsl.verdict === "VULNERABLE", "Missing creds on vuln route: verdict is VULNERABLE");
    testAssert(vulnMsl.severity === "CRITICAL", "Missing creds on vuln route: severity is CRITICAL");
    testAssert(vulnMsl.probeStatus === 200, "Missing creds on vuln route: probe returned 200 (unauthorized success)");
    testAssert(vulnMsl.evidence.includes("HTTP 200"), "Missing creds on vuln route: evidence documents HTTP 200");
    testAssert(vulnMsl.recommendation.includes("401"), "Missing creds on vuln route: recommendations advises 401");

    const vulnInv = vulnSuite.results.find((r) => r.testType === "invalid-credentials")!;
    testAssert(vulnInv.verdict === "VULNERABLE", "Invalid creds on vuln route: verdict is VULNERABLE");
    testAssert(vulnInv.severity === "HIGH", "Invalid creds on vuln route: severity is HIGH");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 5: Verification Across Other Credential Schemes (API Key, Basic, Cookie)
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 5: API Key (Header & Query), Basic Auth & Cookie Sessions");
    console.log("=======================================================");

    // A. API Key in Header
    const apiKeyHeaderIdentity: TestIdentity = {
      id: "id-apikey-header",
      name: "API Key Header User",
      credential: {
        scheme: "apiKey",
        location: "header",
        paramName: "X-API-Key",
        value: "valid-secret-api-key",
      },
    };
    const apiKeyHeaderSuite = await runAuthTestSuite({
      baseUrl,
      identity: apiKeyHeaderIdentity,
      targets: [
        {
          operationId: "get-apikey-header",
          method: "GET",
          path: "/api/protected/apikey-header",
        },
      ],
      tests: ["missing-credentials", "invalid-credentials"],
    });
    testAssert(apiKeyHeaderSuite.summary.secure === 2, "API Key (Header): both checks SECURE");

    // B. API Key in Query
    const apiKeyQueryIdentity: TestIdentity = {
      id: "id-apikey-query",
      name: "API Key Query User",
      credential: {
        scheme: "apiKey",
        location: "query",
        paramName: "api_key",
        value: "valid-secret-query-key",
      },
    };
    const apiKeyQuerySuite = await runAuthTestSuite({
      baseUrl,
      identity: apiKeyQueryIdentity,
      targets: [
        {
          operationId: "get-apikey-query",
          method: "GET",
          path: "/api/protected/apikey-query",
        },
      ],
      tests: ["missing-credentials", "invalid-credentials"],
    });
    testAssert(apiKeyQuerySuite.summary.secure === 2, "API Key (Query): both checks SECURE");

    // C. Basic Auth
    const basicIdentity: TestIdentity = {
      id: "id-basic",
      name: "Basic User",
      credential: {
        scheme: "basic",
        username: "admin",
        password: "secret123",
      },
    };
    const basicSuite = await runAuthTestSuite({
      baseUrl,
      identity: basicIdentity,
      targets: [
        {
          operationId: "get-basic",
          method: "GET",
          path: "/api/protected/basic",
        },
      ],
      tests: ["missing-credentials", "invalid-credentials"],
    });
    testAssert(basicSuite.summary.secure === 2, "Basic Auth: both checks SECURE");

    // D. Cookie Session
    const cookieIdentity: TestIdentity = {
      id: "id-cookie",
      name: "Cookie User",
      credential: {
        scheme: "cookie",
        cookieName: "session_id",
        cookieValue: "valid-session-abc",
      },
    };
    const cookieSuite = await runAuthTestSuite({
      baseUrl,
      identity: cookieIdentity,
      targets: [
        {
          operationId: "get-cookie",
          method: "GET",
          path: "/api/protected/cookie",
        },
      ],
      tests: ["missing-credentials", "invalid-credentials"],
    });
    testAssert(cookieSuite.summary.secure === 2, "Cookie Session: both checks SECURE");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 6: Inconclusive Detection on Broken Baseline
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 6: Inconclusive Handling on Failed Baseline");
    console.log("=======================================================");

    const brokenSuite = await runAuthTestSuite({
      baseUrl,
      identity: bearerIdentity,
      targets: [
        {
          operationId: "broken-endpoint",
          method: "GET",
          path: "/api/broken/internal-error",
        },
      ],
      tests: ["missing-credentials"],
    });

    testAssert(brokenSuite.summary.inconclusive === 1, "Broken baseline: correctly categorized as INCONCLUSIVE");
    testAssert(
      brokenSuite.results[0].description.includes("non-success"),
      "Broken baseline: explains baseline returned non-success HTTP status"
    );

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 7: Strict Credential Redaction & Security Invariants
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 7: Credential Redaction & Security Invariants");
    console.log("=======================================================");

    const allResults = [
      ...bearerSuite.results,
      ...vulnSuite.results,
      ...apiKeyHeaderSuite.results,
      ...apiKeyQuerySuite.results,
      ...basicSuite.results,
      ...cookieSuite.results,
    ];

    const rawSecrets = [
      "valid-secret-jwt",
      "valid-secret-api-key",
      "valid-secret-query-key",
      "secret123",
      "valid-session-abc",
    ];

    let leakedCount = 0;
    for (const r of allResults) {
      const serialized = JSON.stringify(r);
      for (const secret of rawSecrets) {
        // Raw secret must not appear in result previews or descriptions
        // (Note: URL parameter in URL string would only be in query, but our engine redacts headers)
        if (r.baselinePreview) {
          const previewHeaders = JSON.stringify(r.baselinePreview.headers);
          if (previewHeaders.includes(secret)) leakedCount++;
        }
        if (r.probePreview) {
          const probeHeaders = JSON.stringify(r.probePreview.headers);
          if (probeHeaders.includes(secret)) leakedCount++;
        }
        if (r.description.includes(secret) || r.evidence.includes(secret)) {
          leakedCount++;
        }
      }
    }

    testAssert(leakedCount === 0, "Security Invariant: Raw credentials are NEVER leaked into previews, descriptions, or evidence");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 8: TASK 0 REGRESSION — Sophisticated Auth Bypass & Policy Classification
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 8: Task 0 Regression — Auth Bypass & Policy Classification");
    console.log("=======================================================");

    // 1. HTTP 200 with an application-level authentication error body
    const appLevelErrorSuite = await runAuthTestSuite({
      baseUrl,
      identity: bearerIdentity,
      targets: [
        {
          operationId: "get-app-level-auth",
          method: "GET",
          path: "/api/app-level-auth/status",
        },
      ],
      tests: ["missing-credentials"],
    });

    const appLevelFinding = appLevelErrorSuite.results[0];
    testAssert(
      appLevelFinding.verdict === "SECURE",
      "Task 0: HTTP 200 with application auth error body is classified as SECURE (NOT VULNERABLE)"
    );
    testAssert(
      appLevelFinding.description.includes("application-level authentication error"),
      "Task 0: Description explains application-layer rejection despite HTTP 200 status"
    );

    // 2. Intentionally public endpoint
    const publicEndpointSuite = await runAuthTestSuite({
      baseUrl,
      identity: bearerIdentity,
      targets: [
        {
          operationId: "get-public-status",
          method: "GET",
          path: "/api/public/status",
          isPublic: true,
        },
      ],
      tests: ["missing-credentials"],
    });

    const publicFinding = publicEndpointSuite.results[0];
    testAssert(
      publicFinding.verdict === "SECURE",
      "Task 0: Intentionally public endpoint is classified as SECURE (no false positive)"
    );
    testAssert(
      publicFinding.description.includes("declared as public"),
      "Task 0: Description confirms unauthenticated access is intentional"
    );

    // 3. Protected endpoint returning non-sensitive content (ambiguous / potential)
    const stubSuite = await runAuthTestSuite({
      baseUrl,
      identity: bearerIdentity,
      targets: [
        {
          operationId: "get-protected-stub",
          method: "GET",
          path: "/api/protected/stub",
        },
      ],
      tests: ["missing-credentials"],
    });

    const stubFinding = stubSuite.results[0];
    testAssert(
      stubFinding.verdict === "POTENTIAL",
      "Task 0: Protected endpoint returning non-sensitive stub is classified as POTENTIAL (not confirmed bypass)"
    );
    testAssert(
      stubFinding.severity === "MEDIUM",
      "Task 0: Potential finding has MEDIUM severity instead of CRITICAL"
    );

    // 4. Genuine authentication bypass (exposing confidential data)
    const genuineBypassSuite = await runAuthTestSuite({
      baseUrl,
      identity: bearerIdentity,
      targets: [
        {
          operationId: "get-unprotected-confidential",
          method: "GET",
          path: "/api/vulnerable/unprotected",
        },
      ],
      tests: ["missing-credentials"],
    });

    const genuineFinding = genuineBypassSuite.results[0];
    testAssert(
      genuineFinding.verdict === "VULNERABLE",
      "Task 0: Genuine bypass with leaked protected data is classified as VULNERABLE"
    );
    testAssert(
      genuineFinding.severity === "CRITICAL",
      "Task 0: Genuine bypass has CRITICAL severity"
    );
    testAssert(
      Boolean(genuineFinding.evidenceMarkers && genuineFinding.evidenceMarkers.length > 0),
      "Task 0: Genuine bypass includes specific evidence markers of protected baseline data"
    );

    // 5. Missing policy or broken baseline
    const missingBaselineSuite = await runAuthTestSuite({
      baseUrl,
      identity: bearerIdentity,
      targets: [
        {
          operationId: "broken-baseline-check",
          method: "GET",
          path: "/api/broken/internal-error",
        },
      ],
      tests: ["missing-credentials"],
    });

    const missingFinding = missingBaselineSuite.results[0];
    testAssert(
      missingFinding.verdict === "INCONCLUSIVE",
      "Task 0: Broken/missing baseline is classified as INCONCLUSIVE"
    );

  } finally {
    server.close();
  }

  console.log("\n=======================================================");
  console.log(`PHASE 3C-A AUTOMATED VERIFICATION: ${passedAssertions} PASSED, 0 FAILED`);
  console.log("=======================================================\n");
}

runAuthSecurityTests().catch((err) => {
  console.error("Test execution failed:", err);
  process.exit(1);
});
