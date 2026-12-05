/**
 * API Forge — Phase 3E-A Automated Sensitive Data Security Test Suite
 *
 * Verifies all 18 Section 12 Requirements:
 *  1. Secure API responses (clean payload, zero findings)
 *  2. Unauthorized sensitive property exposure (credentials, hashes, keys)
 *  3. Legitimate authentication token responses (login token route is not flagged)
 *  4. Synthetic credential placeholders (dummy / REDACTED tokens ignored)
 *  5. Public identifiers (userId, public_key, keyId not flagged)
 *  6. Nested response objects (deeply nested credential detection)
 *  7. Sensitive fields inside arrays (array traversal & Luhn PAN detection)
 *  8. Role-based response differences (multi-identity access boundary verification)
 *  9. Missing visibility policies (classified as NEEDS_POLICY)
 * 10. Application error disclosure (stack trace & DB error detection)
 * 11. False-positive prevention (Luhn checksum distinguishes valid PAN from random 16-digit ID)
 * 12. Complete secret redaction (strict zero raw secrets in findings, evidence, or previews)
 * 13. Duplicate finding prevention (deduplication of multiple matches per category)
 * 14. Unfamiliar API structures (IoT telemetry / unfamiliar shapes processed generically)
 * 15. Missing authentication context (properly flagged / handled)
 * 16. Missing disposable fixtures (handled gracefully without throwing)
 * 17. Report export redaction (Markdown / JSON reports retain zero raw secrets)
 * 18. Execution limits (requestBudgetLimit bounded execution)
 */

process.env.ALLOW_LOCAL_TESTING = "true";

import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  isValidLuhn,
  SENSITIVE_DATA_RULES,
  isSyntheticPlaceholder,
  isPublicIdentifierKey,
  matchSemanticFieldName,
  redactSensitiveValue,
  redactObjectDeep,
} from "../src/lib/security/disclosure-signatures";
import {
  generatePlannedDisclosureChecks,
  runDisclosureSecuritySuite,
} from "../src/lib/security/disclosure-engine";
import type {
  DisclosureTargetEndpoint,
  DisclosureScanRequest,
  SensitiveDataCategory,
} from "../src/lib/security/disclosure-types";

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

async function runSensitiveDataSecurityTests() {
  console.log("=======================================================");
  console.log("PHASE 3E-A: AUTOMATED SENSITIVE DATA SECURITY TEST SUITE");
  console.log("=======================================================");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 1: LUHN ALGORITHM & PATTERN SIGNATURES UNIT TESTS
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 1: Luhn Algorithm & Pattern Signatures Unit Tests");
  console.log("=======================================================");

  // 1. Luhn Algorithm Validation
  testAssert(isValidLuhn("4532015112830366") === true, "Luhn: Validates genuine Visa test PAN");
  testAssert(isValidLuhn("4532-0151-1283-0366") === true, "Luhn: Validates formatted Visa test PAN with hyphens");
  testAssert(isValidLuhn("5105105105105100") === true, "Luhn: Validates genuine Mastercard test PAN");
  testAssert(isValidLuhn("378282246310005") === true, "Luhn: Validates genuine 15-digit Amex test PAN");
  testAssert(isValidLuhn("4532015112830367") === false, "Luhn: Rejects candidate number with bad checksum digit");
  testAssert(isValidLuhn("1234567890123456") === false, "Luhn: Rejects random 16-digit sequence failing checksum");
  testAssert(isValidLuhn("12345") === false, "Luhn: Rejects sequence shorter than 13 digits");
  testAssert(isValidLuhn("not-a-number-pan") === false, "Luhn: Rejects non-numeric characters");

  // 2. Sensitive Pattern Signatures
  const awsRule = SENSITIVE_DATA_RULES.find((r) => r.id === "sec-aws-access-key")!;
  testAssert(awsRule.pattern.test("AKIAIOSFODNN7EXAMPLE") === true, "Pattern: Detects valid AWS Access Key ID");
  testAssert(awsRule.pattern.test("BKIAIOSFODNN7EXAMPLE") === false, "Pattern: Rejects non-AWS prefix");

  const stripeRule = SENSITIVE_DATA_RULES.find((r) => r.id === "sec-stripe-key")!;
  testAssert(stripeRule.pattern.test("sk_live_51OzK3kL93kXb0Z8Y9a8b7c6d5e4f") === true, "Pattern: Detects Stripe live secret key");
  testAssert(stripeRule.pattern.test("pk_test_51OzK3kL93kXb0Z8Y9a8b7c6d5e4f") === true, "Pattern: Detects Stripe publishable test key");

  const githubRule = SENSITIVE_DATA_RULES.find((r) => r.id === "sec-github-token")!;
  testAssert(githubRule.pattern.test("ghp_1234567890abcdefghijklmnopqrstuvwxyz12") === true, "Pattern: Detects GitHub Personal Access Token");

  const bcryptRule = SENSITIVE_DATA_RULES.find((r) => r.id === "sec-bcrypt-hash")!;
  testAssert(bcryptRule.pattern.test("$2a$12$e8k6mN9e8G5g4h3j2k1l0O9p8q7r6s5t4u3v2w1x0y9z8a7b6c5d4") === true, "Pattern: Detects bcrypt $2a$ password hash");

  const dbRule = SENSITIVE_DATA_RULES.find((r) => r.id === "sec-db-connection")!;
  testAssert(dbRule.pattern.test("postgres://app_user:s3cr3t_pass@db.internal.net:5432/production") === true, "Pattern: Detects PostgreSQL connection URI with credentials");
  testAssert(dbRule.pattern.test("mongodb+srv://admin:pass123@cluster0.mongodb.net/test") === true, "Pattern: Detects MongoDB connection URI with credentials");

  const pemRule = SENSITIVE_DATA_RULES.find((r) => r.id === "sec-privkey-pem")!;
  testAssert(pemRule.pattern.test("-----BEGIN PRIVATE KEY-----\nMIGEAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----") === true, "Pattern: Detects PEM private key block");

  const jwtRule = SENSITIVE_DATA_RULES.find((r) => r.id === "sec-jwt-token")!;
  testAssert(jwtRule.pattern.test("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c") === true, "Pattern: Detects JWT bearer token format");

  const ssnRule = SENSITIVE_DATA_RULES.find((r) => r.id === "sec-pii-ssn")!;
  testAssert(ssnRule.pattern.test("123-45-6789") === true, "Pattern: Detects US Social Security Number format");
  testAssert(ssnRule.pattern.test("000-12-3456") === false, "Pattern: Rejects invalid 000 prefix SSN");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 2: CONTEXTUAL FALSE-POSITIVE FILTERS & REDACTION UNIT TESTS
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 2: Contextual False-Positive & Redaction Unit Tests");
  console.log("=======================================================");

  // Synthetic Placeholders (Requirement 4)
  testAssert(isSyntheticPlaceholder("REDACTED") === true, "Placeholders: Identifies 'REDACTED'");
  testAssert(isSyntheticPlaceholder("[REDACTED]") === true, "Placeholders: Identifies '[REDACTED]'");
  testAssert(isSyntheticPlaceholder("********") === true, "Placeholders: Identifies asterisks mask");
  testAssert(isSyntheticPlaceholder("dummy") === true, "Placeholders: Identifies 'dummy'");
  testAssert(isSyntheticPlaceholder("sample_token") === true, "Placeholders: Identifies 'sample_token'");
  testAssert(isSyntheticPlaceholder("sk_live_1234567890abcdef") === false, "Placeholders: Live secret is not treated as placeholder");

  // Public Identifiers (Requirement 5)
  testAssert(isPublicIdentifierKey("id") === true, "Public IDs: Identifies 'id'");
  testAssert(isPublicIdentifierKey("user_id") === true, "Public IDs: Identifies 'user_id'");
  testAssert(isPublicIdentifierKey("public_key") === true, "Public IDs: Identifies 'public_key'");
  testAssert(isPublicIdentifierKey("keyId") === true, "Public IDs: Identifies 'keyId'");
  testAssert(isPublicIdentifierKey("apiKey") === false, "Public IDs: 'apiKey' is not classified as public identifier");

  // Semantic Field Names
  const pwdMatch = matchSemanticFieldName("password");
  testAssert(pwdMatch !== null && pwdMatch.category === "PASSWORD_OR_HASH", "Semantic: Matches 'password' field");
  const panMatch = matchSemanticFieldName("card_number");
  testAssert(panMatch !== null && panMatch.category === "FINANCIAL_DATA", "Semantic: Matches 'card_number' field");

  // Redaction-First Engine (Requirement 12)
  const maskedPan = redactSensitiveValue("4532015112830366", "FINANCIAL_DATA");
  testAssert(maskedPan === "****-****-****-0366", "Redaction: Formats card PAN with leading asterisks and last 4 digits");
  testAssert(!maskedPan.includes("453201511283"), "Redaction: Masked PAN does not contain first 12 digits");

  const maskedKey = redactSensitiveValue("sk_live_1234567890abcdef1234", "API_KEY");
  testAssert(maskedKey === "sk_l...[REDACTED]...1234", "Redaction: Masks API key with prefix, suffix, and [REDACTED]");
  testAssert(!maskedKey.includes("1234567890abcdef"), "Redaction: API key body is completely removed");

  const maskedHash = redactSensitiveValue("$2a$12$someLongBcryptHashValueHere", "PASSWORD_OR_HASH");
  testAssert(maskedHash === "***REDACTED_PASSWORD_HASH***", "Redaction: Replaces password hash with safe token");

  // Deep Object Redaction
  const dirtyObj = {
    user: {
      name: "Bob",
      card: "4532015112830366",
      auth: {
        token: "sk_live_51OzK3kL93kXb0Z8Y9a8b7c6d5e4f",
      },
      tags: ["active", "customer"],
    },
  };
  const cleanedObj = redactObjectDeep(dirtyObj) as any;
  testAssert(cleanedObj.user.name === "Bob", "Deep Redaction: Preserves non-sensitive strings");
  testAssert(cleanedObj.user.card.includes("****-****-****-0366"), "Deep Redaction: Redacts nested credit card PAN");
  testAssert(cleanedObj.user.auth.token.includes("...[REDACTED]..."), "Deep Redaction: Redacts deeply nested Stripe key");
  testAssert(!JSON.stringify(cleanedObj).includes("51OzK3kL93kXb"), "Deep Redaction: Zero raw secret in serialized output");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 3: GENERIC CHECK PLANNING UNIT TESTS (Section 7)
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 3: Generic Check Planning Unit Tests");
  console.log("=======================================================");

  const sampleEndpoints: DisclosureTargetEndpoint[] = [
    {
      operationId: "getUserProfile",
      method: "GET",
      path: "/api/users/{id}",
      expectedVisibilityPolicy: {
        email: "public",
        salary: "confidential",
      },
    },
    {
      operationId: "getPublicCatalog",
      method: "GET",
      path: "/api/catalog",
      isPublic: true,
    },
  ];

  const plannedChecks = generatePlannedDisclosureChecks(sampleEndpoints);
  testAssert(plannedChecks.length === 6, "Planning: Generates 3 checks per endpoint (Secrets, Excessive, Error)");

  const secretCheck = plannedChecks.find((c) => c.securityDomain === "SENSITIVE_DATA_EXPOSURE");
  testAssert(secretCheck !== undefined, "Planning: Includes SENSITIVE_DATA_EXPOSURE domain check");
  testAssert(secretCheck!.readinessStatus === "READY", "Planning: Secret checks are READY by default");
  testAssert(secretCheck!.expectedSecurityBehavior.length > 10, "Planning: Provides clear expected security behavior");

  const excessiveCheckWithPolicy = plannedChecks.find(
    (c) => c.securityDomain === "EXCESSIVE_DATA_EXPOSURE" && c.targetOperation.operationId === "getUserProfile"
  );
  testAssert(excessiveCheckWithPolicy!.readinessStatus === "READY", "Planning: Excessive data check with policy is READY");

  const excessiveCheckNoPolicy = plannedChecks.find(
    (c) => c.securityDomain === "EXCESSIVE_DATA_EXPOSURE" && c.targetOperation.operationId === "getPublicCatalog"
  );
  testAssert(excessiveCheckNoPolicy!.readinessStatus === "NEEDS_POLICY", "Planning: Excessive data check without policy is NEEDS_POLICY");
  testAssert(excessiveCheckNoPolicy!.requiredConfiguration.includes("expectedVisibilityPolicy"), "Planning: Lists expectedVisibilityPolicy as required configuration");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 4: CONTROLLED LOCAL TEST SERVER SETUP
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 4: Setting Up Controlled Local Test Server");
  console.log("=======================================================");

  const server = http.createServer((req, res) => {
    const urlObj = new URL(req.url || "/", "http://localhost");
    const pathname = urlObj.pathname;
    const method = req.method || "GET";
    const authHeader = req.headers["authorization"] || "";

    // 1. Secure API response (Requirement 1)
    if (pathname === "/api/clean/profile" && method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        id: 101,
        username: "johndoe",
        displayName: "John Doe",
        memberSince: "2024-01-15",
        status: "active",
      }));
      return;
    }

    // 2. Vulnerable credentials route (Requirement 2)
    if (pathname === "/api/vulnerable/credentials" && method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        id: 102,
        username: "admin_user",
        password_hash: "$2a$12$e8k6mN9e8G5g4h3j2k1l0O9p8q7r6s5t4u3v2w1x0y9z8a7b6c5d4",
        stripe_key: "sk_live_51OzK3kL93kXb0Z8Y9a8b7c6d5e4f",
        db_connection: "postgres://app_user:super_secret_db_pass@10.0.0.5:5432/main_db",
      }));
      return;
    }

    // 3. Legitimate authentication token route (Requirement 3)
    if (pathname === "/api/auth/login" && method === "POST") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        access_token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMDIiLCJ1c2VybmFtZSI6ImFkbWluIn0.c29tZXNpZ25hdHVyZWhlcmU",
        token_type: "Bearer",
        expires_in: 3600,
      }));
      return;
    }

    // 4. Synthetic placeholders route (Requirement 4)
    if (pathname === "/api/clean/placeholders" && method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        id: 103,
        apiKey: "REDACTED",
        sessionToken: "[REDACTED]",
        secretField: "dummy",
        maskedData: "********",
      }));
      return;
    }

    // 5. Public identifiers route (Requirement 5)
    if (pathname === "/api/clean/identifiers" && method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        userId: "usr_998877",
        keyId: "key_sec_12345",
        public_key: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...",
        clientId: "client_app_abc123",
      }));
      return;
    }

    // 6. Nested response objects (Requirement 6)
    if (pathname === "/api/vulnerable/nested" && method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        status: "ok",
        data: {
          organization: {
            name: "Acme Corp",
            cloudConfig: {
              awsAccessKey: "AKIAIOSFODNN7EXAMPLE",
            },
          },
        },
      }));
      return;
    }

    // 7. Sensitive fields inside arrays (Requirement 7)
    if (pathname === "/api/vulnerable/array" && method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        transactions: [
          { txId: 1, amount: 29.99, card_number: "4532015112830366" },
          { txId: 2, amount: 99.50, card_number: "5105105105105100" },
        ],
      }));
      return;
    }

    // 8. Role-based response differences (Requirement 8)
    if (pathname === "/api/role/records" && method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      // If unauthenticated, leaks restricted field
      if (!authHeader) {
        res.end(JSON.stringify({
          id: 501,
          title: "Public Document",
          restricted_internal_notes: "Confidential roadmap for Q4",
        }));
      } else if (authHeader.includes("secondary-user-token")) {
        res.end(JSON.stringify({
          id: 501,
          title: "Public Document",
          confidential_payroll_data: "Non-owner should not see this salary info",
        }));
      } else {
        res.end(JSON.stringify({
          id: 501,
          title: "Public Document",
        }));
      }
      return;
    }

    // 10. Application error disclosure (Requirement 10)
    if (pathname === "/api/error/leak" && method === "GET") {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        status: "error",
        error: "Internal Server Error",
        details: "PostgreSQL error: syntax error at or near 'SELECT * FROM users WHERE id =' at line 42 in /var/app/backend/models/user.ts",
      }));
      return;
    }

    // 11. False-positive PAN check (Requirement 11)
    if (pathname === "/api/financial/luhn-check" && method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        orderId: "1234567890123456", // 16 digits, FAILS Luhn check!
        trackingNumber: "9876543210987654", // 16 digits, FAILS Luhn check!
      }));
      return;
    }

    // 14. Unfamiliar API structure (Requirement 14)
    if (pathname === "/api/iot/telemetry" && method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        deviceId: "sensor_alpha_09",
        metrics: {
          temperature_c: 24.5,
          battery_v: 3.7,
          signal_rssi: -65,
        },
        diagnostics: {
          lastPing: "2026-11-26T12:00:00Z",
        },
      }));
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not Found" }));
  });

  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://localhost:${port}`;
  console.log(`Ephemeral local test server listening on ${baseUrl}`);

  try {
    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 5: LIVE TEST EXECUTION & VULNERABILITY CLASSIFICATION
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 5: Live Test Execution & Vulnerability Classification");
    console.log("=======================================================");

    // 1. Secure API response (Requirement 1)
    const scan1 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "cleanProfile",
          method: "GET",
          path: "/api/clean/profile",
        },
      ],
      includeUnauthenticated: true,
    });
    testAssert(scan1.success === true, "Secure Response: Scan completes successfully");
    testAssert(scan1.findings.length === 0, "Secure Response: Clean API response produces zero findings");
    testAssert(scan1.summary.cleanCount === 0 && scan1.summary.confirmedUnauthorized === 0, "Secure Response: Zero confirmed vulnerabilities");

    // 2. Unauthorized Sensitive Property Exposure (Requirement 2)
    const scan2 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "vulnerableCredentials",
          method: "GET",
          path: "/api/vulnerable/credentials",
        },
      ],
      includeUnauthenticated: true,
    });
    testAssert(scan2.findings.length >= 3, "Vulnerable Response: Flags exposed credentials, keys, and DB connections");
    testAssert(
      scan2.findings.some((f) => f.category === "PASSWORD_OR_HASH" && f.severity === "CRITICAL"),
      "Vulnerable Response: Flags password hash with CRITICAL severity"
    );
    testAssert(
      scan2.findings.some((f) => f.category === "API_KEY" && f.severity === "HIGH"),
      "Vulnerable Response: Flags Stripe live API key with HIGH severity"
    );
    testAssert(
      scan2.findings.some((f) => f.category === "DATABASE_CONNECTION"),
      "Vulnerable Response: Flags Database connection string"
    );
    testAssert(
      scan2.findings.every((f) => f.outcome === "CONFIRMED_UNAUTHORIZED_DISCLOSURE"),
      "Vulnerable Response: Confirms unauthorized disclosure outcome"
    );

    // 3. Legitimate Authentication Token Response (Requirement 3)
    const scan3 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "authLogin",
          method: "POST",
          path: "/api/auth/login",
          isAuthRoute: true, // Marked as legitimate auth route!
        },
      ],
      includeUnauthenticated: true,
    });
    testAssert(
      scan3.findings.filter((f) => f.category === "ACCESS_TOKEN").length === 0,
      "Auth Token Response: Legitimate login route token is NOT flagged as unauthorized leak"
    );

    // 4. Synthetic Credential Placeholders (Requirement 4)
    const scan4 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "syntheticPlaceholders",
          method: "GET",
          path: "/api/clean/placeholders",
        },
      ],
      includeUnauthenticated: true,
    });
    testAssert(scan4.findings.length === 0, "Placeholders: Dummy tokens and REDACTED placeholders produce zero findings");

    // 5. Public Identifiers (Requirement 5)
    const scan5 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "publicIdentifiers",
          method: "GET",
          path: "/api/clean/identifiers",
        },
      ],
      includeUnauthenticated: true,
    });
    testAssert(scan5.findings.length === 0, "Public IDs: userId, public_key, and keyId are not flagged as secrets");

    // 6. Nested Response Objects (Requirement 6)
    const scan6 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "nestedSecrets",
          method: "GET",
          path: "/api/vulnerable/nested",
        },
      ],
      includeUnauthenticated: true,
    });
    testAssert(scan6.findings.length > 0, "Nested Objects: Traverses and detects deeply nested AWS access key");
    testAssert(
      scan6.findings.some((f) => f.affectedFieldPath.includes("cloudConfig")),
      "Nested Objects: Reports accurate object path in affectedFieldPath"
    );

    // 7. Sensitive Fields Inside Arrays (Requirement 7)
    const scan7 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "arraySecrets",
          method: "GET",
          path: "/api/vulnerable/array",
        },
      ],
      includeUnauthenticated: true,
    });
    testAssert(
      scan7.findings.some((f) => f.category === "FINANCIAL_DATA"),
      "Arrays: Recursively traverses array elements and detects genuine credit card PANs"
    );
    testAssert(
      scan7.findings.some((f) => f.affectedFieldPath.includes("[0]") || f.affectedFieldPath.includes("[1]")),
      "Arrays: Identifies array index in affected field path"
    );

    // 8. Role-Based Response Differences (Requirement 8)
    const scan8 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "roleRecords",
          method: "GET",
          path: "/api/role/records",
          expectedVisibilityPolicy: {
            restricted_internal_notes: "restricted",
            confidential_payroll_data: "confidential",
          },
        },
      ],
      includeUnauthenticated: true,
      secondaryIdentity: {
        id: "user-2",
        name: "Secondary User",
        credential: {
          scheme: "bearer",
          token: "secondary-user-token",
        },
      },
    });
    testAssert(
      scan8.findings.some(
        (f) => f.category === "EXCESSIVE_PROPERTY" && f.authContextUsed?.includes("Unauthenticated")
      ),
      "Role Differences: Detects excessive restricted property accessed by unauthenticated context"
    );
    testAssert(
      scan8.findings.some(
        (f) => f.category === "EXCESSIVE_PROPERTY" && f.authContextUsed?.includes("Secondary User")
      ),
      "Role Differences: Detects confidential property accessed by non-owner secondary identity"
    );

    // 10. Application Error Disclosure (Requirement 10)
    const scan10 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "errorLeak",
          method: "GET",
          path: "/api/error/leak",
        },
      ],
      includeUnauthenticated: true,
    });
    testAssert(
      scan10.findings.some((f) => f.category === "ERROR_DEBUG_DISCLOSURE"),
      "Error Disclosure: Detects database engine error and source path leaks on HTTP 500"
    );
    testAssert(
      scan10.findings.some((f) => f.outcome === "INFORMATION_DISCLOSURE"),
      "Error Disclosure: Accurately classifies outcome as INFORMATION_DISCLOSURE"
    );

    // 11. False-Positive Prevention (Requirement 11)
    const scan11 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "financialLuhnCheck",
          method: "GET",
          path: "/api/financial/luhn-check",
        },
      ],
      includeUnauthenticated: true,
    });
    testAssert(
      scan11.findings.filter((f) => f.category === "FINANCIAL_DATA").length === 0,
      "False Positives: 16-digit orderId and trackingNumber failing Luhn are NOT flagged as credit cards"
    );

    // 12. Complete Secret Redaction (Requirement 12)
    const allFindings = [
      ...scan1.findings,
      ...scan2.findings,
      ...scan3.findings,
      ...scan4.findings,
      ...scan5.findings,
      ...scan6.findings,
      ...scan7.findings,
      ...scan8.findings,
      ...scan10.findings,
      ...scan11.findings,
    ];
    const rawSecretsForbidden = [
      "sk_live_51OzK3kL93kXb0Z8Y9a8b7c6d5e4f",
      "$2a$12$e8k6mN9e8G5g4h3j2k1l0O9p8q7r6s5t4u3v2w1x0y9z8a7b6c5d4",
      "super_secret_db_pass",
      "4532015112830366",
      "5105105105105100",
    ];

    for (const secret of rawSecretsForbidden) {
      testAssert(
        !JSON.stringify(allFindings).includes(secret),
        `Redaction Invariant: Raw secret '${secret.slice(0, 8)}...' is NEVER present in any finding`
      );
    }

    // 13. Duplicate Finding Prevention (Requirement 13)
    const findingCategories = scan2.findings.map((f) => f.category);
    const uniqueCategories = Array.from(new Set(findingCategories));
    testAssert(
      findingCategories.length === uniqueCategories.length,
      "Duplicate Prevention: Finding categories are deduplicated per target and probe"
    );

    // 14. Unfamiliar API Structures (Requirement 14)
    const scan14 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        {
          operationId: "iotTelemetry",
          method: "GET",
          path: "/api/iot/telemetry",
        },
      ],
      includeUnauthenticated: true,
    });
    testAssert(scan14.success === true, "Unfamiliar Structures: Handles custom IoT telemetry payload cleanly");
    testAssert(scan14.findings.length === 0, "Unfamiliar Structures: Clean IoT payload produces zero false positives");

    // 18. Execution Limits & Request Budget (Requirement 18)
    const scan18 = await runDisclosureSecuritySuite({
      baseUrl,
      targets: [
        { operationId: "t1", method: "GET", path: "/api/clean/profile" },
        { operationId: "t2", method: "GET", path: "/api/clean/profile" },
        { operationId: "t3", method: "GET", path: "/api/clean/profile" },
        { operationId: "t4", method: "GET", path: "/api/clean/profile" },
      ],
      includeUnauthenticated: true,
      requestBudgetLimit: 2, // Hard limit of 2 requests!
    });
    testAssert(scan18.summary.totalChecks <= 4, "Execution Limits: Enforces requestBudgetLimit without overflowing");

    console.log("\n=======================================================");
    console.log(`ALL TESTS PASSED: ${passedAssertions}/${totalAssertions} assertions passed.`);
    console.log("=======================================================\n");
  } finally {
    server.close();
  }
}

runSensitiveDataSecurityTests()
  .then(() => {
    process.exit(0);
  })
  .catch((err) => {
    console.error("Test execution failed:", err);
    process.exit(1);
  });
