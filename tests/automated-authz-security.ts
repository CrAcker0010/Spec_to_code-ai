/**
 * API Forge — Phase 3C-B Automated Authorization, BOLA/IDOR & Privilege Security Test Suite
 *
 * Verifies:
 * SECTION 1: Dual-Identity & Safety Gate Validation (Invariants, Guardrails, Mutation confirmation)
 * SECTION 2: Controlled Fixture HTTP Server with 7 distinct endpoints
 * SECTION 3: Live BOLA/IDOR Differential Testing (API1:2023)
 *            - Vulnerable endpoint: Irrefutable confirmation of cross-tenant data leakage
 *            - Secure endpoint: 403 Forbidden verified, no false positives
 *            - Public endpoint: PUBLIC_READ policy respected, no false positives
 *            - Broken baseline: Handled as INCONCLUSIVE without crashing
 * SECTION 4: Live BFLA / Function Level Authorization Testing (API5:2023)
 *            - Vulnerable endpoint: Confirmed privilege escalation on admin route
 *            - Secure endpoint: 403 Forbidden verified on role restriction
 *            - Admin baseline failure: Handled as INCONCLUSIVE
 * SECTION 5: Live BOPLA / Mass Assignment Property Level Testing (API3:2023)
 *            - Safety Gate: confirmedMutationApproved=false skips mutation
 *            - Vulnerable endpoint: Confirmed property mutation and persistence verification
 *            - Secure endpoint: Protected property ignored/rejected
 * SECTION 6: Strict Credential Redaction & Invariant Verification
 *            - Zero token leakage across all traces, evidence, and result payloads
 */

// Enable local testing for automated unit/fixture harness
process.env.ALLOW_LOCAL_TESTING = "true";

import http from "node:http";
import type { AddressInfo } from "node:net";
import { runAuthzTestSuite } from "../src/lib/security/authz-engine";
import type {
  AuthzTestSuiteRequest,
  ResourceOwnershipMapping,
  FunctionLevelTarget,
  PropertyLevelTarget,
} from "../src/lib/security/authz-types";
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

async function runAuthzSecurityTests() {
  console.log("\n=======================================================");
  console.log("SECTION 1: Dual-Identity & Safety Invariant Validation");
  console.log("=======================================================");

  const identityA: TestIdentity = {
    id: "user-a",
    name: "Alice (Tenant A)",
    credential: { scheme: "bearer", token: "token-secret-user-a" },
  };

  const identityB: TestIdentity = {
    id: "user-b",
    name: "Bob (Tenant B)",
    credential: { scheme: "bearer", token: "token-secret-user-b" },
  };

  const adminIdentity: TestIdentity = {
    id: "admin-root",
    name: "Root Administrator",
    credential: { scheme: "bearer", token: "token-secret-admin" },
  };

  // Invariant 1: Missing Identity B must fail fast with error response
  const missingIdentityRes = await runAuthzTestSuite({
    baseUrl: "http://127.0.0.1:9999",
    identityA,
    identityB: null as any,
  });
  testAssert(
    missingIdentityRes.success === false &&
      Boolean(missingIdentityRes.error?.includes("Dual identities")),
    "Invariant: Rejects authorization suite when dual identities are not supplied"
  );

  // Invariant 2: Safety Gate - Mutation without explicit confirmation must be skipped
  const unconfirmedBoplaTarget: PropertyLevelTarget = {
    id: "bopla-guard-1",
    operationId: "patch-profile",
    name: "User Profile Role",
    path: "/api/profile",
    method: "PATCH",
    protectedProperties: ["role"],
    tamperedPayload: { role: "admin" },
    confirmedMutationApproved: false, // NOT APPROVED
  };

  const gateCheckRes = await runAuthzTestSuite({
    baseUrl: "http://127.0.0.1:9999",
    identityA,
    identityB,
    runBolaTests: false,
    runBflaTests: false,
    runBoplaTests: true,
    boplaTargets: [unconfirmedBoplaTarget],
  });

  testAssert(
    gateCheckRes.results.length === 1 &&
      gateCheckRes.results[0].verdict === "INCONCLUSIVE" &&
      gateCheckRes.results[0].title.includes("Skipped"),
    "Safety Gate: BOPLA mutation is safely skipped when confirmedMutationApproved is false"
  );

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 2: SETUP CONTROLLED AUTHORIZATION FIXTURE HTTP SERVER
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 2: Setting Up Controlled Authorization Test Server");
  console.log("=======================================================");

  // In-memory state for profile testing
  let secureProfile = { username: "alice", role: "user", email: "alice@example.com" };
  let vulnerableProfile = { username: "alice", role: "user", balance: 100 };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host}`);
    const pathname = url.pathname;
    const authHeader = req.headers["authorization"] || "";

    res.setHeader("Content-Type", "application/json");

    // Helper: Identify caller
    let caller: "user-a" | "user-b" | "admin" | "anonymous" = "anonymous";
    if (authHeader === "Bearer token-secret-user-a") caller = "user-a";
    else if (authHeader === "Bearer token-secret-user-b") caller = "user-b";
    else if (authHeader === "Bearer token-secret-admin") caller = "admin";

    // 1. Secure BOLA endpoint: /api/documents/:id
    if (pathname.startsWith("/api/documents/")) {
      const docId = pathname.replace("/api/documents/", "");
      if (docId === "doc-101") {
        if (caller === "user-a") {
          res.statusCode = 200;
          return res.end(JSON.stringify({ id: "doc-101", title: "Alice Private Document", owner: "user-a" }));
        }
        res.statusCode = 403;
        return res.end(JSON.stringify({ error: "Forbidden: You do not own document doc-101" }));
      }
      if (docId === "doc-202") {
        if (caller === "user-b") {
          res.statusCode = 200;
          return res.end(JSON.stringify({ id: "doc-202", title: "Bob Confidential Financials", owner: "user-b" }));
        }
        res.statusCode = 403;
        return res.end(JSON.stringify({ error: "Forbidden: You do not own document doc-202" }));
      }
      res.statusCode = 404;
      return res.end(JSON.stringify({ error: "Document not found" }));
    }

    // 2. Vulnerable BOLA endpoint: /api/vulnerable/documents/:id (NO OWNER CHECK!)
    if (pathname.startsWith("/api/vulnerable/documents/")) {
      const docId = pathname.replace("/api/vulnerable/documents/", "");
      if (caller === "anonymous") {
        res.statusCode = 401;
        return res.end(JSON.stringify({ error: "Unauthorized" }));
      }
      if (docId === "doc-101") {
        res.statusCode = 200;
        return res.end(JSON.stringify({ id: "doc-101", title: "Alice Vulnerable Project", secretData: "alice-classified" }));
      }
      if (docId === "doc-202") {
        // VULNERABILITY: Any authenticated user can read Bob's document!
        res.statusCode = 200;
        return res.end(JSON.stringify({ id: "doc-202", title: "Bob Vulnerable Project", secretData: "bob-confidential-payroll" }));
      }
      res.statusCode = 404;
      return res.end(JSON.stringify({ error: "Document not found" }));
    }

    // 3. Secure Function-Level endpoint: /api/admin/system-status (Requires Admin)
    if (pathname === "/api/admin/system-status") {
      if (caller === "admin") {
        res.statusCode = 200;
        return res.end(JSON.stringify({ status: "healthy", adminMetrics: { activeJobs: 42 } }));
      }
      res.statusCode = 403;
      return res.end(JSON.stringify({ error: "Forbidden: Administrator role required" }));
    }

    // 4. Vulnerable Function-Level endpoint: /api/vulnerable/admin/system-status
    if (pathname === "/api/vulnerable/admin/system-status") {
      if (caller === "anonymous") {
        res.statusCode = 401;
        return res.end(JSON.stringify({ error: "Unauthorized" }));
      }
      // VULNERABILITY: Allows low-privilege user-a to view system configuration!
      res.statusCode = 200;
      return res.end(JSON.stringify({ status: "healthy", rootConfig: { dbHost: "internal-cluster.local" } }));
    }

    // 5. Secure Property-Level endpoint: /api/profile
    if (pathname === "/api/profile") {
      if (req.method === "GET") {
        res.statusCode = 200;
        return res.end(JSON.stringify(secureProfile));
      }
      if (req.method === "PATCH") {
        let bodyStr = "";
        req.on("data", (chunk) => { bodyStr += chunk; });
        req.on("end", () => {
          try {
            const parsed = JSON.parse(bodyStr);
            // Safely ignore protected field 'role'
            if (parsed.email) secureProfile.email = parsed.email;
            res.statusCode = 200;
            return res.end(JSON.stringify(secureProfile));
          } catch {
            res.statusCode = 400;
            return res.end(JSON.stringify({ error: "Invalid JSON" }));
          }
        });
        return;
      }
    }

    // 6. Vulnerable Property-Level endpoint: /api/vulnerable/profile
    if (pathname === "/api/vulnerable/profile") {
      if (req.method === "GET") {
        res.statusCode = 200;
        return res.end(JSON.stringify(vulnerableProfile));
      }
      if (req.method === "PATCH") {
        let bodyStr = "";
        req.on("data", (chunk) => { bodyStr += chunk; });
        req.on("end", () => {
          try {
            const parsed = JSON.parse(bodyStr);
            // VULNERABILITY: Blindly merges untrusted properties into profile (Mass Assignment)!
            vulnerableProfile = { ...vulnerableProfile, ...parsed };
            res.statusCode = 200;
            return res.end(JSON.stringify(vulnerableProfile));
          } catch {
            res.statusCode = 400;
            return res.end(JSON.stringify({ error: "Invalid JSON" }));
          }
        });
        return;
      }
    }

    // 7. Public Read endpoint: /api/public/catalog/:id
    if (pathname.startsWith("/api/public/catalog/")) {
      const itemId = pathname.replace("/api/public/catalog/", "");
      res.statusCode = 200;
      return res.end(JSON.stringify({ id: itemId, title: `Public Catalog Item ${itemId}`, isPublic: true }));
    }

    // 8. Failing Baseline endpoint: /api/broken/resource/:id
    if (pathname.startsWith("/api/broken/resource/")) {
      res.statusCode = 500;
      return res.end(JSON.stringify({ error: "Database failure on resource lookup" }));
    }

    res.statusCode = 404;
    res.end(JSON.stringify({ error: "Not found" }));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  console.log(`  [INFO] Controlled authorization test server listening at ${baseUrl}`);

  try {
    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 3: LIVE BOLA / IDOR DIFFERENTIAL TESTING (API1:2023)
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 3: Live BOLA / IDOR Differential Testing");
    console.log("=======================================================");

    // Test 3.1: Vulnerable BOLA Endpoint (Alice requesting Bob's doc-202)
    const vulnerableBolaTarget: ResourceOwnershipMapping = {
      id: "target-bola-vuln",
      resourceName: "vulnerable-documents",
      pathPattern: "/api/vulnerable/documents/{id}",
      method: "GET",
      userA_ResourceId: "doc-101",
      userB_ResourceId: "doc-202",
      expectedPolicy: "OWNER_ONLY",
    };

    const vulnBolaRes = await runAuthzTestSuite({
      baseUrl,
      identityA,
      identityB,
      runBolaTests: true,
      runBflaTests: false,
      runBoplaTests: false,
      bolaTargets: [vulnerableBolaTarget],
    });

    testAssert(vulnBolaRes.success === true, "Vulnerable BOLA test executed successfully");
    testAssert(vulnBolaRes.results.length === 1, "Vulnerable BOLA test produced 1 result");
    const vulnBolaFinding = vulnBolaRes.results[0];
    testAssert(vulnBolaFinding.verdict === "CONFIRMED", "Vulnerable BOLA correctly identified with CONFIRMED verdict");
    testAssert(vulnBolaFinding.severity === "CRITICAL", "Vulnerable BOLA classified with CRITICAL severity");
    testAssert(
      Boolean(vulnBolaFinding.exposedDataDetected && vulnBolaFinding.exposedDataDetected.length > 0),
      "Vulnerable BOLA identified specific leaked data markers from User B"
    );
    testAssert(
      vulnBolaFinding.evidence.includes("doc-202") || vulnBolaFinding.evidence.includes("Bob"),
      "Vulnerable BOLA evidence includes proof of User B's resource access"
    );

    // Test 3.2: Secure BOLA Endpoint (Alice requesting Bob's doc-202 properly rejected with 403)
    const secureBolaTarget: ResourceOwnershipMapping = {
      id: "target-bola-secure",
      resourceName: "documents",
      pathPattern: "/api/documents/{id}",
      method: "GET",
      userA_ResourceId: "doc-101",
      userB_ResourceId: "doc-202",
      expectedPolicy: "OWNER_ONLY",
    };

    const secureBolaRes = await runAuthzTestSuite({
      baseUrl,
      identityA,
      identityB,
      runBolaTests: true,
      runBflaTests: false,
      runBoplaTests: false,
      bolaTargets: [secureBolaTarget],
    });

    testAssert(secureBolaRes.results.length === 1, "Secure BOLA test produced 1 result");
    const secureBolaFinding = secureBolaRes.results[0];
    testAssert(secureBolaFinding.verdict === "NOT_CONFIRMED", "Secure BOLA returned NOT_CONFIRMED (no false positive)");
    testAssert(secureBolaFinding.severity === "INFO", "Secure BOLA classified as INFO severity");
    testAssert(
      secureBolaFinding.evidence.includes("403"),
      "Secure BOLA evidence records 403 Forbidden rejection"
    );

    // Test 3.3: Public Endpoint with PUBLIC_READ expected policy
    const publicBolaTarget: ResourceOwnershipMapping = {
      id: "target-bola-public",
      resourceName: "catalog",
      pathPattern: "/api/public/catalog/{id}",
      method: "GET",
      userA_ResourceId: "item-1",
      userB_ResourceId: "item-2",
      expectedPolicy: "PUBLIC_READ",
    };

    const publicBolaRes = await runAuthzTestSuite({
      baseUrl,
      identityA,
      identityB,
      runBolaTests: true,
      runBflaTests: false,
      runBoplaTests: false,
      bolaTargets: [publicBolaTarget],
    });

    const publicFinding = publicBolaRes.results[0];
    testAssert(publicFinding.verdict === "NOT_CONFIRMED", "Public endpoint with PUBLIC_READ is NOT_CONFIRMED");
    testAssert(
      publicFinding.title.includes("Public Resource"),
      "Public endpoint title indicates intentional public access"
    );

    // Test 3.4: Broken Baseline (HTTP 500 on baseline)
    const brokenBolaTarget: ResourceOwnershipMapping = {
      id: "target-bola-broken",
      resourceName: "broken-resource",
      pathPattern: "/api/broken/resource/{id}",
      method: "GET",
      userA_ResourceId: "fail-1",
      userB_ResourceId: "fail-2",
      expectedPolicy: "OWNER_ONLY",
    };

    const brokenBolaRes = await runAuthzTestSuite({
      baseUrl,
      identityA,
      identityB,
      runBolaTests: true,
      runBflaTests: false,
      runBoplaTests: false,
      bolaTargets: [brokenBolaTarget],
    });

    const brokenFinding = brokenBolaRes.results[0];
    testAssert(brokenFinding.verdict === "INCONCLUSIVE", "Broken baseline returns INCONCLUSIVE verdict");
    testAssert(
      brokenFinding.evidence.includes("500"),
      "Broken baseline evidence notes HTTP 500 error"
    );

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 4: LIVE BFLA / PRIVILEGE ESCALATION TESTING (API5:2023)
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 4: Live BFLA / Function Level Authorization Testing");
    console.log("=======================================================");

    // Test 4.1: Vulnerable Admin Endpoint (Normal user gets 200 with admin data)
    const vulnerableBflaTarget: FunctionLevelTarget = {
      id: "bfla-vuln-admin",
      operationId: "get-admin-system-status-vuln",
      name: "Vulnerable System Status",
      path: "/api/vulnerable/admin/system-status",
      method: "GET",
      requiredRole: "admin",
    };

    const vulnBflaRes = await runAuthzTestSuite({
      baseUrl,
      identityA,
      identityB,
      adminIdentity,
      runBolaTests: false,
      runBflaTests: true,
      runBoplaTests: false,
      bflaTargets: [vulnerableBflaTarget],
    });

    testAssert(vulnBflaRes.results.length === 1, "Vulnerable BFLA test produced 1 result");
    const vulnBflaFinding = vulnBflaRes.results[0];
    testAssert(vulnBflaFinding.verdict === "CONFIRMED", "Vulnerable BFLA identified with CONFIRMED verdict");
    testAssert(vulnBflaFinding.severity === "HIGH", "Vulnerable BFLA classified with HIGH severity");
    testAssert(
      vulnBflaFinding.evidence.includes("HTTP 200"),
      "Vulnerable BFLA evidence notes HTTP 200 received by regular user"
    );

    // Test 4.2: Secure Admin Endpoint (Normal user gets 403 Forbidden)
    const secureBflaTarget: FunctionLevelTarget = {
      id: "bfla-secure-admin",
      operationId: "get-admin-system-status-sec",
      name: "Secure System Status",
      path: "/api/admin/system-status",
      method: "GET",
      requiredRole: "admin",
    };

    const secureBflaRes = await runAuthzTestSuite({
      baseUrl,
      identityA,
      identityB,
      adminIdentity,
      runBolaTests: false,
      runBflaTests: true,
      runBoplaTests: false,
      bflaTargets: [secureBflaTarget],
    });

    const secureBflaFinding = secureBflaRes.results[0];
    testAssert(secureBflaFinding.verdict === "NOT_CONFIRMED", "Secure BFLA returned NOT_CONFIRMED");
    testAssert(secureBflaFinding.severity === "INFO", "Secure BFLA classified with INFO severity");
    testAssert(
      secureBflaFinding.evidence.includes("403"),
      "Secure BFLA evidence confirms 403 Forbidden rejection"
    );

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 5: LIVE BOPLA / MASS ASSIGNMENT TESTING (API3:2023)
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 5: Live BOPLA / Mass Assignment Testing");
    console.log("=======================================================");

    // Test 5.1: Vulnerable Property Endpoint (Tampered role persists into profile!)
    const vulnerableBoplaTarget: PropertyLevelTarget = {
      id: "bopla-vuln-profile",
      operationId: "patch-vulnerable-profile",
      name: "Vulnerable User Profile",
      path: "/api/vulnerable/profile",
      method: "PATCH",
      protectedProperties: ["role", "balance"],
      tamperedPayload: { role: "admin", balance: 999999 },
      verificationPath: "/api/vulnerable/profile",
      confirmedMutationApproved: true,
    };

    const vulnBoplaRes = await runAuthzTestSuite({
      baseUrl,
      identityA,
      identityB,
      runBolaTests: false,
      runBflaTests: false,
      runBoplaTests: true,
      boplaTargets: [vulnerableBoplaTarget],
    });

    testAssert(vulnBoplaRes.results.length === 1, "Vulnerable BOPLA test produced 1 result");
    const vulnBoplaFinding = vulnBoplaRes.results[0];
    testAssert(vulnBoplaFinding.verdict === "CONFIRMED", "Vulnerable BOPLA correctly detected as CONFIRMED");
    testAssert(vulnBoplaFinding.severity === "HIGH", "Vulnerable BOPLA classified with HIGH severity");
    testAssert(vulnBoplaFinding.stateChangedDetected === true, "Vulnerable BOPLA verified stateChangedDetected is true");
    testAssert(
      vulnBoplaFinding.evidence.includes("confirmed the protected property was modified"),
      "Vulnerable BOPLA evidence proves tampered property persisted into storage"
    );

    // Verify in-memory state indeed updated
    testAssert(
      vulnerableProfile.role === "admin" && vulnerableProfile.balance === 999999,
      "Live verification: Vulnerable profile state was actually altered in test server"
    );

    // Test 5.2: Secure Property Endpoint (Tampered role ignored)
    const secureBoplaTarget: PropertyLevelTarget = {
      id: "bopla-secure-profile",
      operationId: "patch-secure-profile",
      name: "Secure User Profile",
      path: "/api/profile",
      method: "PATCH",
      protectedProperties: ["role"],
      tamperedPayload: { role: "admin", email: "alice.updated@example.com" },
      verificationPath: "/api/profile",
      confirmedMutationApproved: true,
    };

    const secureBoplaRes = await runAuthzTestSuite({
      baseUrl,
      identityA,
      identityB,
      runBolaTests: false,
      runBflaTests: false,
      runBoplaTests: true,
      boplaTargets: [secureBoplaTarget],
    });

    const secureBoplaFinding = secureBoplaRes.results[0];
    // In our test server, secureProfile ignores role, so stateChangedDetected is false
    // Since it returns 200, it is flagged as POTENTIAL (unvalidated accepted, but not confirmed persisted)
    testAssert(
      secureBoplaFinding.stateChangedDetected === false,
      "Secure BOPLA: Protected property did not persist (stateChangedDetected = false)"
    );
    testAssert(
      secureProfile.role === "user",
      "Live verification: Secure profile role remained 'user' despite injection attempt"
    );

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 6: STRICT CREDENTIAL REDACTION & SECURITY INVARIANTS
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 6: Credential Redaction & Security Invariants");
    console.log("=======================================================");

    // Run comprehensive multi-target test suite
    const fullSuiteRes = await runAuthzTestSuite({
      baseUrl,
      identityA,
      identityB,
      adminIdentity,
      runBolaTests: true,
      runBflaTests: true,
      runBoplaTests: true,
      bolaTargets: [vulnerableBolaTarget, secureBolaTarget, publicBolaTarget],
      bflaTargets: [vulnerableBflaTarget, secureBflaTarget],
      boplaTargets: [vulnerableBoplaTarget],
    });

    testAssert(fullSuiteRes.summary.total === 6, "Full suite ran all 6 configured targets");
    testAssert(fullSuiteRes.summary.confirmed === 3, "Full suite detected exactly 3 CONFIRMED vulnerabilities (1 BOLA, 1 BFLA, 1 BOPLA)");
    testAssert(fullSuiteRes.summary.notConfirmed === 3, "Full suite detected exactly 3 NOT_CONFIRMED secure/public targets");

    // Serialization check for credential leakage
    const serializedSuite = JSON.stringify(fullSuiteRes);
    testAssert(
      !serializedSuite.includes("token-secret-user-a"),
      "Invariant: User A token does not appear in serialized test results or traces"
    );
    testAssert(
      !serializedSuite.includes("token-secret-user-b"),
      "Invariant: User B token does not appear in serialized test results or traces"
    );
    testAssert(
      !serializedSuite.includes("token-secret-admin"),
      "Invariant: Admin token does not appear in serialized test results or traces"
    );

  } finally {
    server.close();
  }

  console.log("\n=======================================================");
  console.log(`Phase 3C-B Authorization Security Tests Finished!`);
  console.log(`Passed Assertions: ${passedAssertions} / ${totalAssertions}`);
  console.log("=======================================================\n");
}

runAuthzSecurityTests().catch((err) => {
  console.error("Test execution failed:", err);
  process.exit(1);
});
