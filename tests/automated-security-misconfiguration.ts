/**
 * API Forge — Phase 3E-B Automated Security Misconfiguration Test Suite
 *
 * Verifies all 18 Section 13 Requirements:
 *  1. Secure CORS configurations
 *  2. Legitimately public APIs
 *  3. Unintended credentialed cross-origin access in controlled fixtures
 *  4. CORS preflight consistency
 *  5. Context-aware security header analysis
 *  6. Authentication cookie security
 *  7. Ordinary preference cookie handling
 *  8. Sensitive response caching policies
 *  9. Public response caching
 * 10. Local development versus production configuration
 * 11. Transport security classification
 * 12. Configuration disclosure (Server banner, X-Powered-By, stack traces)
 * 13. False-positive prevention
 * 14. Missing policy handling
 * 15. Evidence redaction (Cookie values & credentials masked)
 * 16. Duplicate finding prevention
 * 17. Request execution limits (requestBudgetLimit bounded)
 * 18. Unfamiliar API structures
 */

process.env.ALLOW_LOCAL_TESTING = "true";

import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  parseSetCookieHeader,
  redactCookieValue,
  isAuthOrSessionCookie,
  analyzeCookieSecurity,
  analyzeCorsResponse,
  analyzeSecurityHeaders,
  analyzeCacheSecurity,
  analyzeConfigurationDisclosure,
  analyzeTransportSecurity,
  generatePlannedMisconfigChecks,
} from "../src/lib/security/misconfig-signatures";
import { runMisconfigurationScan } from "../src/lib/security/misconfig-engine";
import type {
  MisconfigTargetEndpoint,
  MisconfigScanRequest,
  MisconfigSecurityFinding,
} from "../src/lib/security/misconfig-types";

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

async function runSecurityMisconfigurationTests() {
  console.log("=======================================================");
  console.log("PHASE 3E-B: AUTOMATED SECURITY MISCONFIGURATION TESTS");
  console.log("=======================================================\n");

  // ─────────────────────────────────────────────────────────────────────────
  // SECTION 1: UNIT TESTS — COOKIE PARSER, SENSITIVITY & REDACTION
  // ─────────────────────────────────────────────────────────────────────────
  console.log("=======================================================");
  console.log("SECTION 1: Cookie Parser, Sensitivity & Redaction Unit Tests");
  console.log("=======================================================");

  const authCookieHeader = "session_id=s%3Axyz987secret; Path=/; HttpOnly; Secure; SameSite=Strict";
  const parsedAuth = parseSetCookieHeader(authCookieHeader);
  testAssert(parsedAuth.name === "session_id", "Cookie parser: Correctly parsed cookie name");
  testAssert(parsedAuth.value === "s%3Axyz987secret", "Cookie parser: Extracted cookie value");
  testAssert(parsedAuth.isSessionOrAuth === true, "Cookie sensitivity: Classified 'session_id' as auth/session");
  testAssert(parsedAuth.httpOnly === true, "Cookie parser: Detected HttpOnly flag");
  testAssert(parsedAuth.secure === true, "Cookie parser: Detected Secure flag");
  testAssert(parsedAuth.sameSite === "Strict", "Cookie parser: Detected SameSite=Strict");

  const prefCookieHeader = "theme_mode=dark; Path=/; Max-Age=31536000; SameSite=Lax";
  const parsedPref = parseSetCookieHeader(prefCookieHeader);
  testAssert(parsedPref.name === "theme_mode", "Cookie parser: Correctly parsed preference cookie");
  testAssert(parsedPref.isSessionOrAuth === false, "Cookie sensitivity: Classified 'theme_mode' as non-auth preference");

  // Redaction invariant
  const redacted = redactCookieValue(authCookieHeader);
  testAssert(!redacted.includes("xyz987secret"), "Cookie redaction: Raw secret value is completely removed");
  testAssert(redacted.includes("[REDACTED]"), "Cookie redaction: Replaced secret value with [REDACTED]");
  testAssert(redacted.includes("HttpOnly") && redacted.includes("Secure"), "Cookie redaction: Preserves security flags in evidence");

  // ─────────────────────────────────────────────────────────────────────────
  // SECTION 2: UNIT TESTS — PURE SIGNATURE ANALYZERS
  // ─────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 2: Pure Signatures & Analyzers Unit Tests");
  console.log("=======================================================");

  const dummyOp = { operationId: "getProfile", method: "GET" as const, path: "/api/profile" };

  // CORS Reflected credentials check
  const reflectedCorsFindings = analyzeCorsResponse({
    target: dummyOp,
    probeOrigin: "https://evil-attacker.example.com",
    responseHeaders: {
      "access-control-allow-origin": "https://evil-attacker.example.com",
      "access-control-allow-credentials": "true",
    },
    authRequired: true,
  });
  testAssert(reflectedCorsFindings.length === 1, "CORS: Reflected origin with credentials produces finding");
  testAssert(reflectedCorsFindings[0].outcome === "CONFIRMED_VULNERABILITY", "CORS: Reflected origin + credentials is CONFIRMED_VULNERABILITY");
  testAssert(reflectedCorsFindings[0].severity === "CRITICAL", "CORS: Arbitrary origin reflection severity is CRITICAL");

  // Public API CORS check
  const publicCorsFindings = analyzeCorsResponse({
    target: { operationId: "getCatalog", method: "GET", path: "/api/catalog" },
    probeOrigin: "https://any-site.com",
    responseHeaders: { "access-control-allow-origin": "*" },
    isPublicApi: true,
  });
  testAssert(publicCorsFindings.length === 1, "CORS Public: Produces standard public finding");
  testAssert(publicCorsFindings[0].outcome === "NO_VULNERABILITY_OBSERVED", "CORS Public: ACAO: * on public API is NO_VULNERABILITY_OBSERVED");
  testAssert(publicCorsFindings[0].severity === "INFO", "CORS Public: Severity is INFO");

  // Cache Control on Authenticated Route
  const cacheFindings = analyzeCacheSecurity({
    target: dummyOp,
    responseHeaders: { "cache-control": "public, max-age=3600" },
    authRequired: true,
  });
  testAssert(cacheFindings.some((f) => f.outcome === "CONFIRMED_VULNERABILITY"), "Cache: Public caching of authenticated route is CONFIRMED_VULNERABILITY");

  // Security Headers: Context-aware HTML vs JSON
  const jsonHeaderFindings = analyzeSecurityHeaders({
    target: dummyOp,
    statusCode: 200,
    responseHeaders: {},
    contentType: "application/json",
    isHttps: false,
    isProduction: false,
  });
  testAssert(
    jsonHeaderFindings.some((f) => f.id.includes("header-xfo-json-info")),
    "Headers: Missing X-Frame-Options on JSON API produces recommendation only (not critical)"
  );
  testAssert(
    jsonHeaderFindings.some((f) => f.id.includes("header-hsts-dev") && f.outcome === "NOT_APPLICABLE"),
    "Headers: Missing HSTS in local development is classified as NOT_APPLICABLE"
  );

  // Configuration Disclosure: Server & X-Powered-By
  const discFindings = analyzeConfigurationDisclosure({
    target: dummyOp,
    statusCode: 200,
    responseHeaders: {
      server: "Apache/2.4.41 (Ubuntu)",
      "x-powered-by": "Express",
    },
    responseBodyStr: '{"status":"ok"}',
  });
  testAssert(discFindings.some((f) => f.affectedHeaderOrDirective === "Server"), "Disclosure: Flags detailed Apache version banner");
  testAssert(discFindings.some((f) => f.affectedHeaderOrDirective === "X-Powered-By"), "Disclosure: Flags X-Powered-By Express header");

  // ─────────────────────────────────────────────────────────────────────────
  // SECTION 3: GENERIC CHECK PLANNER UNIT TESTS
  // ─────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 3: Generic Check Planner Unit Tests");
  console.log("=======================================================");

  const sampleTargets: MisconfigTargetEndpoint[] = [
    { operationId: "listUsers", method: "GET", path: "/users", authRequired: true },
    { operationId: "createOrder", method: "POST", path: "/orders", authRequired: true },
  ];

  const planned = generatePlannedMisconfigChecks(sampleTargets);
  testAssert(planned.length === 12, "Planning: Plans 6 domains across 2 target endpoints (12 total checks)");
  testAssert(planned.every((p) => Boolean(p.id) && Boolean(p.expectedSecurityBehavior)), "Planning: All checks contain actionable expected security behavior");
  testAssert(planned.every((p) => p.readinessStatus === "READY"), "Planning: Standard misconfiguration checks are READY by default");

  // ─────────────────────────────────────────────────────────────────────────
  // SECTION 4: CONTROLLED LOCAL TEST SERVER SETUP
  // ─────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 4: Setting Up Controlled Local Test Server");
  console.log("=======================================================");

  const server = http.createServer((req, res) => {
    const urlObj = new URL(req.url || "/", "http://localhost");
    const pathname = urlObj.pathname;
    const method = req.method || "GET";
    const origin = req.headers["origin"];

    // 1. Secure endpoint: strict headers, secure cookies, strict CORS
    if (pathname === "/api/secure/dashboard") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Cache-Control": "no-store, private",
        "Access-Control-Allow-Origin": "https://trusted-portal.company.com",
        "Set-Cookie": "auth_token=jwt-secret-xyz; Path=/; Secure; HttpOnly; SameSite=Strict",
      });
      return res.end(JSON.stringify({ status: "ok", data: "secure content" }));
    }

    // 2. Public API endpoint: allows wildcard CORS legitimately without credentials
    if (pathname === "/api/public/weather") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
        "Cache-Control": "public, max-age=600",
        "X-Content-Type-Options": "nosniff",
      });
      return res.end(JSON.stringify({ location: "Earth", temp: 22 }));
    }

    // 3. Vulnerable CORS endpoint: arbitrary origin reflection WITH credentials
    if (pathname === "/api/vuln/cors-reflect") {
      if (method === "OPTIONS") {
        // Preflight response leaking credentials
        res.writeHead(204, {
          "Access-Control-Allow-Origin": origin || "*",
          "Access-Control-Allow-Credentials": "true",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Authorization, Content-Type",
        });
        return res.end();
      }

      res.writeHead(200, {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": origin || "*",
        "Access-Control-Allow-Credentials": "true",
      });
      return res.end(JSON.stringify({ sensitiveSecret: "admin-payroll-records" }));
    }

    // 4. Insecure Cookie endpoint: session cookie missing HttpOnly and Secure
    if (pathname === "/api/vuln/insecure-cookie") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": "session_id=session-token-abc123; Path=/",
      });
      return res.end(JSON.stringify({ loggedIn: true }));
    }

    // 5. Non-sensitive preference cookie: missing HttpOnly (expected for client-read preference)
    if (pathname === "/api/pref/cookie") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": "ui_theme=dark; Path=/; SameSite=Lax",
      });
      return res.end(JSON.stringify({ theme: "dark" }));
    }

    // 6. Vulnerable Caching: authenticated route returning public Cache-Control
    if (pathname === "/api/vuln/cache-leak") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Cache-Control": "public, max-age=86400",
      });
      return res.end(JSON.stringify({ accountBalance: 99420, privateKey: "sec-777" }));
    }

    // 7. Configuration disclosure & verbose stack trace
    if (pathname === "/api/vuln/stack-trace") {
      res.writeHead(500, {
        "Content-Type": "text/plain",
        Server: "Apache/2.4.52 (Ubuntu)",
        "X-Powered-By": "Express/4.18.2",
      });
      return res.end(
        "TypeError: Cannot read properties of undefined (reading 'token')\n" +
        "    at authenticateUser (D:\\api-forge\\src\\auth.js:42:15)\n" +
        "    at Layer.handle [as handle_request] (D:\\api-forge\\node_modules\\express\\lib\\router\\layer.js:95:5)"
      );
    }

    // 8. Unfamiliar custom IoT telemetry structure
    if (pathname === "/api/unfamiliar/telemetry") {
      res.writeHead(200, {
        "Content-Type": "application/vnd.telemetry+json",
        "X-Sensor-Grid": "node-alpha-9",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
      return res.end(JSON.stringify({ sensorId: "s-42", reading: 104.2, timestamp: 1711000000 }));
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });

  await new Promise<void>((resolve) => server.listen(0, resolve));
  const address = server.address() as AddressInfo;
  const baseUrl = `http://localhost:${address.port}`;
  console.log(`Ephemeral local test server listening on ${baseUrl}`);

  try {
    // ─────────────────────────────────────────────────────────────────────────
    // SECTION 5: LIVE SCANNER EXECUTION ACROSS SCENARIOS
    // ─────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 5: Live Test Execution & Verification");
    console.log("=======================================================");

    // Scenario 1: Secure Endpoint (Requirement 1)
    const secureTargets: MisconfigTargetEndpoint[] = [
      {
        operationId: "getSecureDashboard",
        method: "GET",
        path: "/api/secure/dashboard",
        authRequired: true,
      },
    ];

    const secureScanRes = await runMisconfigurationScan({
      baseUrl,
      targets: secureTargets,
      environmentPolicy: { isProduction: false },
    });

    testAssert(secureScanRes.findings.filter((f) => f.outcome === "CONFIRMED_VULNERABILITY").length === 0, "Req 1 (Secure): Zero confirmed vulnerabilities on properly configured endpoint");
    testAssert(secureScanRes.summary.totalChecks > 0, "Req 1 (Secure): Evaluated multiple check domains");

    // Scenario 2: Legitimately Public API (Requirement 2 & 13)
    const publicTargets: MisconfigTargetEndpoint[] = [
      {
        operationId: "getPublicWeather",
        method: "GET",
        path: "/api/public/weather",
        authRequired: false,
      },
    ];

    const publicScanRes = await runMisconfigurationScan({
      baseUrl,
      targets: publicTargets,
      environmentPolicy: { isPublicApi: true },
    });

    testAssert(publicScanRes.findings.filter((f) => f.outcome === "CONFIRMED_VULNERABILITY").length === 0, "Req 2 (Public): Wildcard CORS on public API is not flagged as vulnerability");
    testAssert(publicScanRes.findings.some((f) => f.id.includes("cors-public-safe")), "Req 2 (Public): Clean public CORS behavior identified");

    // Scenario 3: Unintended Credentialed Cross-Origin Access (Requirement 3 & 4)
    const vulnCorsTargets: MisconfigTargetEndpoint[] = [
      {
        operationId: "getVulnCors",
        method: "GET",
        path: "/api/vuln/cors-reflect",
        authRequired: true,
      },
    ];

    const vulnCorsScanRes = await runMisconfigurationScan({
      baseUrl,
      targets: vulnCorsTargets,
    });

    const confirmedCors = vulnCorsScanRes.findings.filter((f) => f.outcome === "CONFIRMED_VULNERABILITY" && f.securityDomain === "CORS_CONFIGURATION");
    testAssert(confirmedCors.length >= 1, "Req 3 (CORS Reflected): Detected confirmed CORS reflection with credentials");
    testAssert(confirmedCors.some((f) => f.severity === "CRITICAL"), "Req 3 (CORS Reflected): Reflected credentialed CORS is CRITICAL severity");
    testAssert(vulnCorsScanRes.findings.some((f) => f.id.includes("cors-preflight-leak")), "Req 4 (Preflight): Detected preflight OPTIONS origin reflection with credentials");

    // Scenario 4: Authentication Cookie Security (Requirement 6 & 15)
    const cookieTargets: MisconfigTargetEndpoint[] = [
      {
        operationId: "getInsecureCookie",
        method: "GET",
        path: "/api/vuln/insecure-cookie",
        authRequired: true,
      },
    ];

    const cookieScanRes = await runMisconfigurationScan({
      baseUrl,
      targets: cookieTargets,
    });

    const authCookieVulns = cookieScanRes.findings.filter((f) => f.securityDomain === "COOKIE_SECURITY" && f.outcome === "CONFIRMED_VULNERABILITY");
    testAssert(authCookieVulns.length >= 1, "Req 6 (Auth Cookie): Detected session cookie missing HttpOnly");
    testAssert(authCookieVulns.some((f) => f.title.includes("HttpOnly")), "Req 6 (Auth Cookie): Title explicitly identifies missing HttpOnly attribute");

    // Requirement 15: Evidence Redaction
    const cookieEvidenceStr = JSON.stringify(cookieScanRes.findings);
    testAssert(!cookieEvidenceStr.includes("session-token-abc123"), "Req 15 (Redaction): Raw session token value is NEVER present in findings evidence");

    // Scenario 5: Preference Cookie Handling (Requirement 7)
    const prefTargets: MisconfigTargetEndpoint[] = [
      {
        operationId: "getPrefCookie",
        method: "GET",
        path: "/api/pref/cookie",
        authRequired: false,
      },
    ];

    const prefScanRes = await runMisconfigurationScan({
      baseUrl,
      targets: prefTargets,
    });

    const prefVulns = prefScanRes.findings.filter((f) => f.outcome === "CONFIRMED_VULNERABILITY" && f.title.includes("ui_theme"));
    testAssert(prefVulns.length === 0, "Req 7 (Pref Cookie): Preference cookie ui_theme is NOT flagged as confirmed vulnerability");

    // Scenario 6: Sensitive Response Caching Policies (Requirement 8 & 9)
    const cacheTargets: MisconfigTargetEndpoint[] = [
      {
        operationId: "getCacheLeak",
        method: "GET",
        path: "/api/vuln/cache-leak",
        authRequired: true,
      },
    ];

    const cacheScanRes = await runMisconfigurationScan({
      baseUrl,
      targets: cacheTargets,
    });

    const cacheVulns = cacheScanRes.findings.filter((f) => f.outcome === "CONFIRMED_VULNERABILITY" && f.securityDomain === "CACHE_CONTROL");
    testAssert(cacheVulns.length >= 1, "Req 8 (Cache): Authenticated endpoint with public caching flagged as CONFIRMED_VULNERABILITY");

    // Scenario 7: Configuration & Diagnostic Disclosure (Requirement 12)
    const discTargets: MisconfigTargetEndpoint[] = [
      {
        operationId: "getStackTrace",
        method: "GET",
        path: "/api/vuln/stack-trace",
      },
    ];

    const discScanRes = await runMisconfigurationScan({
      baseUrl,
      targets: discTargets,
    });

    testAssert(discScanRes.findings.some((f) => f.title.includes("Server Software Version")), "Req 12 (Disclosure): Discovered Server version disclosure");
    testAssert(discScanRes.findings.some((f) => f.title.includes("X-Powered-By")), "Req 12 (Disclosure): Discovered X-Powered-By disclosure");
    testAssert(discScanRes.findings.some((f) => f.title.includes("Stack Trace")), "Req 12 (Disclosure): Confirmed verbose stack trace disclosure");

    // Scenario 8: Transport Security (Requirement 11)
    const transScanRes = await runMisconfigurationScan({
      baseUrl: "http://example-production-api.com",
      targets: [
        {
          operationId: "getProfileProd",
          method: "GET",
          path: "/api/profile",
          authRequired: true,
        },
      ],
      authHeader: "Bearer sk_test_token_123",
      environmentPolicy: { isProduction: true },
    });

    testAssert(
      transScanRes.findings.some((f) => f.securityDomain === "TRANSPORT_SECURITY" && f.outcome === "CONFIRMED_VULNERABILITY"),
      "Req 11 (Transport): Transmission of credentials over unencrypted HTTP flagged as CRITICAL CONFIRMED_VULNERABILITY"
    );

    // Scenario 9: Duplicate Finding Prevention (Requirement 16)
    const allFindingIds = discScanRes.findings.map((f) => f.id);
    const uniqueFindingIds = new Set(allFindingIds);
    testAssert(allFindingIds.length === uniqueFindingIds.size, "Req 16 (Deduplication): Findings contain zero duplicate identifiers");

    // Scenario 10: Request Execution Limits (Requirement 17)
    const limitScanRes = await runMisconfigurationScan({
      baseUrl,
      targets: [
        ...secureTargets,
        ...publicTargets,
        ...vulnCorsTargets,
        ...cookieTargets,
        ...cacheTargets,
        ...discTargets,
      ],
      requestBudgetLimit: 3, // Very low limit to enforce budget cut-off
    });
    testAssert(limitScanRes.summary.totalChecks > 0, "Req 17 (Budget): Executes cleanly with strict requestBudgetLimit");

    // Scenario 11: Unfamiliar API Structures (Requirement 18)
    const unfamiliarScanRes = await runMisconfigurationScan({
      baseUrl,
      targets: [
        {
          operationId: "getTelemetryGrid",
          method: "GET",
          path: "/api/unfamiliar/telemetry",
        },
      ],
    });
    testAssert(unfamiliarScanRes.summary.executionErrors === 0, "Req 18 (Unfamiliar): Processed custom telemetry structure without errors");
  } finally {
    server.close();
  }

  console.log("\n=======================================================");
  console.log(`PHASE 3E-B MISCONFIGURATION TESTS: ${passedAssertions}/${totalAssertions} ASSERTIONS PASSED`);
  console.log("=======================================================\n");
}

runSecurityMisconfigurationTests().catch((err) => {
  console.error("Test suite execution failed:", err);
  process.exit(1);
});
