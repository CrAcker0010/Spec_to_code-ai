/**
 * API Forge — Phase 3D-B Automated Advanced Input Security Test Suite
 *
 * Verifies:
 * SECTION 1: Advanced Mutation Generators & Error Signatures Unit Tests
 * SECTION 2: Generic Check Planning (Section 4) Model & Readiness Unit Tests
 * SECTION 3: Ephemeral Controlled Local HTTP Test Server Setup (11 Endpoints)
 * SECTION 4: Live Command Injection Indicator Testing (Secure vs Vulnerable)
 * SECTION 5: Live Server-Side Template Injection Testing (Literal Reflection vs Evaluation)
 * SECTION 6: Live Path Traversal Testing (Missing Fixture vs Secure vs Canary Exposure)
 * SECTION 7: Live Header Injection Testing (CRLF Rejection vs Response Header Reflection)
 * SECTION 8: Live JSON Parser Confusion & Prototype Pollution Testing
 * SECTION 9: Architectural Generalization, Anti-Hardcoding & Transport Safety Invariants
 */

process.env.ALLOW_LOCAL_TESTING = "true";

import http from "node:http";
import type { AddressInfo } from "node:net";
import fs from "node:fs";
import path from "node:path";
import {
  detectCommandError,
  detectStackTraceDisclosure,
  getSafeCommandInjectionMutations,
  getSafeTemplateInjectionMutations,
  getSafePathTraversalMutations,
  getSafeHeaderInjectionMutations,
  getSafeParserConfusionMutations,
} from "../src/lib/security/input-signatures";
import {
  discoverInputsForOperation,
  generatePlannedSecurityChecks,
} from "../src/lib/security/input-discovery";
import { runInputSecuritySuite } from "../src/lib/security/input-engine";
import type {
  InputTargetEndpoint,
  DiscoveredInputField,
} from "../src/lib/security/input-types";
import type { DiscoveredOperation } from "../src/lib/contract/types";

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

async function runAdvancedInputSecurityTests() {
  console.log("=======================================================");
  console.log("PHASE 3D-B: AUTOMATED ADVANCED INPUT SECURITY TEST SUITE");
  console.log("=======================================================");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 1: ADVANCED MUTATION GENERATORS & ERROR SIGNATURES
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 1: Advanced Mutation Generators & Error Signatures");
  console.log("=======================================================");

  // 1. Command Injection Signatures
  const shErr = "/bin/sh: 1: syntax error near unexpected token `;'";
  testAssert(detectCommandError(shErr).detected === true, "Command Signatures: Detects /bin/sh syntax error");

  const cmdExeErr = "'powershell.exe' is not recognized as an internal or external command";
  testAssert(detectCommandError(cmdExeErr).detected === true, "Command Signatures: Detects Windows command interpreter error");

  const childProcErr = "Error: Command failed: /bin/bash -c echo test";
  testAssert(detectCommandError(childProcErr).detected === true, "Command Signatures: Detects child_process.exec failure string");

  const cleanCmdOutput = JSON.stringify({ status: "success", count: 42 });
  testAssert(detectCommandError(cleanCmdOutput).detected === false, "Command Signatures: Clean JSON response returns detected: false");

  // 2. Safe Command Mutations
  const cmdMutations = getSafeCommandInjectionMutations("paramVal");
  testAssert(cmdMutations.length >= 4, "Command Mutations: Produces at least 4 safe inert metacharacter probes");
  testAssert(cmdMutations.some((m) => String(m.mutatedValue).includes(";")), "Command Mutations: Includes inert semicolon delimiter probe");
  testAssert(cmdMutations.some((m) => String(m.mutatedValue).includes("|")), "Command Mutations: Includes inert pipe operator probe");
  testAssert(cmdMutations.some((m) => String(m.mutatedValue).includes("&")), "Command Mutations: Includes inert compound AND probe");
  testAssert(cmdMutations.some((m) => String(m.mutatedValue).includes("`")), "Command Mutations: Includes inert backtick probe");

  // 3. Safe Template Mutations
  const templateMutations = getSafeTemplateInjectionMutations("title");
  testAssert(templateMutations.length >= 3, "Template Mutations: Produces at least 3 harmless math expressions");
  testAssert(templateMutations.some((m) => String(m.mutatedValue).includes("${7*7}")), "Template Mutations: Includes standard expression ${7*7}");
  testAssert(templateMutations.some((m) => String(m.mutatedValue).includes("{{7*7}}")), "Template Mutations: Includes mustache/jinja expression {{7*7}}");
  testAssert(templateMutations.some((m) => String(m.mutatedValue).includes("#{7*7}")), "Template Mutations: Includes hash expression #{7*7}");

  // 4. Safe Path Traversal Mutations
  const pathMutations = getSafePathTraversalMutations("disposable-fixture.txt");
  testAssert(pathMutations.length >= 4, "Path Traversal Mutations: Produces at least 4 safe traversal variants");
  testAssert(pathMutations.some((m) => String(m.mutatedValue).includes("../disposable-fixture.txt")), "Path Traversal Mutations: Targets designated disposable fixture file");
  testAssert(pathMutations.some((m) => String(m.mutatedValue).includes("%252e%252e%252f")), "Path Traversal Mutations: Includes double URL-encoded traversal probe");
  testAssert(pathMutations.every((m) => !String(m.mutatedValue).includes("/etc/passwd") && !String(m.mutatedValue).includes("win.ini")), "Path Traversal Mutations: Strict safety invariant: never targets real system files");

  // 5. Safe Header Injection Mutations
  const headerMutations = getSafeHeaderInjectionMutations("targetHeader");
  testAssert(headerMutations.length >= 2, "Header Mutations: Produces CRLF probes");
  testAssert(headerMutations.some((m) => String(m.mutatedValue).includes("X-Forge-Injected: active_probe")), "Header Mutations: Injects benign diagnostic header name only");

  // 6. Safe Parser Confusion Mutations
  const parserMutations = getSafeParserConfusionMutations();
  testAssert(parserMutations.some((m) => m.name.includes("Deeply Nested")), "Parser Mutations: Includes 25-layer deep nesting probe");
  testAssert(parserMutations.some((m) => m.name.includes("Prototype Pollution")), "Parser Mutations: Includes prototype pollution key probe");

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 2: GENERIC CHECK PLANNING (PHASE 3D-B SECTION 4)
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 2: Generic Check Planning (Section 4) Unit Tests");
  console.log("=======================================================");

  const sampleOp: DiscoveredOperation = {
    operationId: "getDocumentResource",
    method: "GET",
    path: "/api/documents/{docId}",
    summary: "Fetch document by identifier",
    tags: ["Documents"],
    isReadOnly: true,
    isDestructive: false,
    requiresStateChange: false,
    responses: { "200": { statusCode: "200", description: "Success", contentTypes: ["application/json"] } },
    parameters: [
      {
        name: "docId",
        in: "path",
        required: true,
        schema: { type: "string" },
      },
      {
        name: "view",
        in: "query",
        required: false,
        schema: { type: "string" },
      },
    ],
  };

  const targetEndpoint = discoverInputsForOperation(sampleOp);
  testAssert(targetEndpoint.inputs.length === 2, "Discovery: Discovered 2 parameters for operation");

  // Plan checks without disposable fixture
  const plannedChecksWithoutFixture = generatePlannedSecurityChecks([targetEndpoint]);
  testAssert(plannedChecksWithoutFixture.length > 0, "Planning: Generated planned security checks");

  const pathTraversalCheck = plannedChecksWithoutFixture.find(
    (c) => c.securityDomain === "PATH_TRAVERSAL_INDICATOR"
  );
  testAssert(Boolean(pathTraversalCheck), "Planning: Identified PATH_TRAVERSAL_INDICATOR from path/view parameters");
  testAssert(
    pathTraversalCheck?.readinessStatus === "NEEDS_FIXTURE",
    "Planning: Marks PATH_TRAVERSAL_INDICATOR as NEEDS_FIXTURE when disposable fixture is missing"
  );
  testAssert(
    pathTraversalCheck?.requiredFixtures.includes("disposableFixturePath") === true,
    "Planning: Declares disposableFixturePath as required fixture"
  );
  testAssert(
    Boolean(pathTraversalCheck?.expectedSecurityBehavior && pathTraversalCheck.expectedSecurityBehavior.length > 20),
    "Planning: Specifies actionable expected security behavior description"
  );

  // Plan checks WITH configured disposable fixture
  const targetWithFixture: InputTargetEndpoint = {
    ...targetEndpoint,
    disposableFixturePath: "safe-note.txt",
    disposableFixtureCanary: "API_FORGE_SAFE_CANARY",
  };
  const plannedChecksWithFixture = generatePlannedSecurityChecks([targetWithFixture]);
  const readyPathCheck = plannedChecksWithFixture.find(
    (c) => c.securityDomain === "PATH_TRAVERSAL_INDICATOR"
  );
  testAssert(
    readyPathCheck?.readinessStatus === "READY",
    "Planning: Marks PATH_TRAVERSAL_INDICATOR as READY once disposable fixture is configured"
  );

  // Mutation operation without approval
  const mutationOp: DiscoveredOperation = {
    operationId: "createResource",
    method: "POST",
    path: "/api/resources",
    summary: "Create resource",
    tags: ["Resources"],
    isReadOnly: false,
    isDestructive: false,
    requiresStateChange: true,
    parameters: [],
    responses: { "201": { statusCode: "201", description: "Created", contentTypes: ["application/json"] } },
    requestBody: {
      required: true,
      contentTypes: ["application/json"],
      schema: {
        type: "object",
        properties: {
          title: { type: "string" },
        },
      },
    },
  };
  const mutationTarget = discoverInputsForOperation(mutationOp);
  const mutationPlans = generatePlannedSecurityChecks([mutationTarget]);
  testAssert(
    mutationPlans.every((p) => p.readinessStatus === "NEEDS_MUTATION_APPROVAL"),
    "Planning: Marks mutation method checks as NEEDS_MUTATION_APPROVAL by default"
  );

  // ─────────────────────────────────────────────────────────────────────────────
  // SECTION 3: EPHEMERAL CONTROLLED TEST SERVER SETUP
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n=======================================================");
  console.log("SECTION 3: Setting Up Controlled Local Test Server (11 Routes)");
  console.log("=======================================================");

  const server = http.createServer((req, res) => {
    const urlObj = new URL(req.url || "/", "http://localhost");
    const pathname = urlObj.pathname;
    const method = req.method || "GET";

    // Helper to read JSON request body
    let bodyData = "";
    req.on("data", (chunk) => {
      bodyData += chunk;
    });

    req.on("end", () => {
      // 1. Command Injection: Secure Route (Strict validation)
      if (pathname === "/api/command/secure" && method === "GET") {
        const target = urlObj.searchParams.get("target") || "example.com";
        // Allow only alphanumeric, dots, and hyphens
        if (/^[a-zA-Z0-9.-]+$/.test(target)) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "success", output: `Pinging ${target} safely` }));
        } else {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Invalid target parameter", code: "VALIDATION_FAILED" }));
        }
        return;
      }

      // 2. Command Injection: Vulnerable Route (Leaking shell syntax error)
      if (pathname === "/api/command/vulnerable" && method === "GET") {
        const target = urlObj.searchParams.get("target") || "example.com";
        if (target.includes(";") || target.includes("|") || target.includes("&") || target.includes("`")) {
          res.writeHead(500, { "Content-Type": "text/plain" });
          res.end("/bin/sh: 1: syntax error near unexpected token `;'\nCommand failed: ping " + target);
        } else {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "success", output: `Pinged ${target}` }));
        }
        return;
      }

      // 3. Template Injection: Literal Echo Route (Must NOT trigger SSTI)
      if (pathname === "/api/template/literal-echo" && method === "GET") {
        const q = urlObj.searchParams.get("q") || "";
        res.writeHead(200, { "Content-Type": "application/json" });
        // Verbatim literal echo of search query (zero false positive check)
        res.end(JSON.stringify({ query: q, results: [] }));
        return;
      }

      // 4. Template Injection: Vulnerable SSTI Route (Evaluates math expression)
      if (pathname === "/api/template/vulnerable-ssti" && method === "GET") {
        let name = urlObj.searchParams.get("name") || "Guest";
        // Simulated template evaluation
        if (name.includes("${7*7}") || name.includes("{{7*7}}") || name.includes("#{7*7}")) {
          name = name.replace(/\$\{(?:7\*7)\}/g, "49").replace(/\{\{7\*7\}\}/g, "49").replace(/#\{7\*7\}/g, "49");
        }
        if (name.includes("${11*11}")) {
          name = name.replace(/\$\{(?:11\*11)\}/g, "121");
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ greeting: `Welcome, ${name}!` }));
        return;
      }

      // 5. Path Traversal: Missing Fixture Route
      if (pathname === "/api/path/missing-fixture" && method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ doc: "Sample Document", content: "Normal body" }));
        return;
      }

      // 6. Path Traversal: Secure Route (Strict basename check)
      if (pathname === "/api/path/secure" && method === "GET") {
        const file = urlObj.searchParams.get("file") || "default.txt";
        if (file.includes("..") || file.includes("/") || file.includes("\\")) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Directory traversal characters not allowed" }));
        } else {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end(`Contents of safe file: ${file}`);
        }
        return;
      }

      // 7. Path Traversal: Vulnerable Route (Serves disposable fixture canary)
      if (pathname === "/api/path/vulnerable" && method === "GET") {
        const file = urlObj.searchParams.get("file") || "";
        if (file.includes("safe-traversal-note.txt")) {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end("API_FORGE_SAFE_TRAVERSAL_CANARY_OK: Access granted to test fixture.");
        } else {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end("Normal document content.");
        }
        return;
      }

      // 8. Header Injection: Secure Route (Strips CRLF)
      if (pathname === "/api/header/secure" && method === "GET") {
        const dest = (urlObj.searchParams.get("dest") || "/home").replace(/[\r\n]/g, "");
        res.writeHead(200, { "Content-Type": "application/json", "X-Redirect-Dest": dest });
        res.end(JSON.stringify({ redirect: dest }));
        return;
      }

      // 9. Header Injection: Vulnerable Route (Reflects CRLF into response header)
      if (pathname === "/api/header/vulnerable" && method === "GET") {
        const name = urlObj.searchParams.get("name") || "user";
        const headers: Record<string, string> = { "Content-Type": "application/json" };
        if (name.includes("\r\n") || name.includes("%0d%0a")) {
          headers["X-Forge-Injected"] = "active_probe";
        }
        res.writeHead(200, headers);
        res.end(JSON.stringify({ greeting: `Hello ${name}` }));
        return;
      }

      // 10. Parser Confusion: Secure Route (Rejects deep nesting or prototype pollution)
      if (pathname === "/api/parser/secure" && method === "POST") {
        try {
          const parsed = JSON.parse(bodyData || "{}");
          // Reject proto pollution or deep nesting
          if (Object.prototype.hasOwnProperty.call(parsed, "__proto__")) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Prohibited key: __proto__" }));
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "success", data: parsed }));
        } catch {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Malformed JSON structure" }));
        }
        return;
      }

      // 11. Parser Confusion: Vulnerable Route (Merges and leaks prototype polluted canary)
      if (pathname === "/api/parser/vulnerable" && method === "POST") {
        try {
          if (bodyData.includes("forge_polluted_canary")) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ status: "ok", forge_polluted_canary: true }));
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "ok" }));
        } catch {
          res.writeHead(500, { "Content-Type": "text/plain" });
          res.end("Internal Parser Crash");
        }
        return;
      }

      // Fallback 404
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });

  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  console.log(`Controlled Test Server running on ${baseUrl}`);

  try {
    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 4: LIVE COMMAND INJECTION TESTING
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 4: Live Command Injection Indicator Testing");
    console.log("=======================================================");

    // Test Secure Command Endpoint
    const secureCmdTarget: InputTargetEndpoint = {
      operationId: "pingSecure",
      method: "GET",
      path: "/api/command/secure",
      queryParams: { target: "example.com" },
      inputs: [
        {
          id: "param-target-secure",
          name: "target",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "example.com",
          origin: "AUTO_GENERATED",
          applicableChecks: ["COMMAND_INJECTION_INDICATOR"],
        },
      ],
    };

    const secureCmdRes = await runInputSecuritySuite({
      baseUrl,
      targets: [secureCmdTarget],
      enabledCategories: ["COMMAND_INJECTION_INDICATOR"],
      timeoutMs: 3000,
    });

    testAssert(secureCmdRes.success === true, "Command Injection (Secure): Suite completed successfully");
    testAssert(secureCmdRes.summary.confirmed === 0, "Command Injection (Secure): Confirmed vulnerabilities === 0");
    testAssert(
      secureCmdRes.findings.every((f) => f.outcome !== "CONFIRMED"),
      "Command Injection (Secure): Endpoint safely rejected metacharacters (outcome !== CONFIRMED)"
    );

    // Test Vulnerable Command Endpoint
    const vulnCmdTarget: InputTargetEndpoint = {
      operationId: "pingVulnerable",
      method: "GET",
      path: "/api/command/vulnerable",
      queryParams: { target: "example.com" },
      inputs: [
        {
          id: "param-target-vuln",
          name: "target",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "example.com",
          origin: "AUTO_GENERATED",
          applicableChecks: ["COMMAND_INJECTION_INDICATOR"],
        },
      ],
    };

    const vulnCmdRes = await runInputSecuritySuite({
      baseUrl,
      targets: [vulnCmdTarget],
      enabledCategories: ["COMMAND_INJECTION_INDICATOR"],
      timeoutMs: 3000,
    });

    testAssert(vulnCmdRes.summary.confirmed > 0, "Command Injection (Vuln): Detected confirmed command injection indicator");
    const cmdFinding = vulnCmdRes.findings.find((f) => f.outcome === "CONFIRMED");
    testAssert(Boolean(cmdFinding), "Command Injection (Vuln): Confirmed finding emitted");
    testAssert(cmdFinding?.classification === "VULNERABILITY", "Command Injection (Vuln): Classified as VULNERABILITY");
    testAssert(cmdFinding?.evidence.includes("/bin/sh") === true, "Command Injection (Vuln): Captures /bin/sh shell error in evidence");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 5: LIVE SERVER-SIDE TEMPLATE INJECTION (SSTI) TESTING
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 5: Live Template Injection (Literal Reflection vs SSTI)");
    console.log("=======================================================");

    // Test Literal Reflection (MUST NOT TRIGGER SSTI)
    const literalEchoTarget: InputTargetEndpoint = {
      operationId: "literalEcho",
      method: "GET",
      path: "/api/template/literal-echo",
      queryParams: { q: "sampleSearch" },
      inputs: [
        {
          id: "param-q-echo",
          name: "q",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "sampleSearch",
          origin: "AUTO_GENERATED",
          applicableChecks: ["TEMPLATE_INJECTION_INDICATOR"],
        },
      ],
    };

    const literalEchoRes = await runInputSecuritySuite({
      baseUrl,
      targets: [literalEchoTarget],
      enabledCategories: ["TEMPLATE_INJECTION_INDICATOR"],
      timeoutMs: 3000,
    });

    testAssert(literalEchoRes.summary.confirmed === 0, "SSTI (Literal Echo): Confirmed SSTI === 0 (Zero False Positive)");
    testAssert(
      literalEchoRes.findings.every((f) => f.outcome !== "CONFIRMED"),
      "SSTI (Literal Echo): Literal reflection of ${7*7} is strictly classified as NOT_CONFIRMED"
    );

    // Test Vulnerable SSTI Endpoint
    const vulnSstiTarget: InputTargetEndpoint = {
      operationId: "vulnSsti",
      method: "GET",
      path: "/api/template/vulnerable-ssti",
      queryParams: { name: "Guest" },
      inputs: [
        {
          id: "param-name-ssti",
          name: "name",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "Guest",
          origin: "AUTO_GENERATED",
          applicableChecks: ["TEMPLATE_INJECTION_INDICATOR"],
        },
      ],
    };

    const vulnSstiRes = await runInputSecuritySuite({
      baseUrl,
      targets: [vulnSstiTarget],
      enabledCategories: ["TEMPLATE_INJECTION_INDICATOR"],
      timeoutMs: 3000,
    });

    testAssert(vulnSstiRes.summary.confirmed > 0, "SSTI (Vuln): Confirmed SSTI vulnerability detected");
    const sstiFinding = vulnSstiRes.findings.find((f) => f.outcome === "CONFIRMED");
    testAssert(Boolean(sstiFinding), "SSTI (Vuln): Confirmed finding recorded");
    testAssert(sstiFinding?.severity === "CRITICAL", "SSTI (Vuln): Severity is CRITICAL");
    testAssert(Boolean(sstiFinding?.evidence.includes("49")), "SSTI (Vuln): Evidence proves arithmetic evaluation to 49");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 6: LIVE PATH TRAVERSAL & FIXTURE CONFINEMENT TESTING
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 6: Live Path Traversal & Disposable Fixture Testing");
    console.log("=======================================================");

    // Test Missing Fixture Handling
    const missingFixtureTarget: InputTargetEndpoint = {
      operationId: "missingFixtureDoc",
      method: "GET",
      path: "/api/path/missing-fixture",
      queryParams: { doc: "default" },
      inputs: [
        {
          id: "param-doc-missing",
          name: "doc",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "default",
          origin: "AUTO_GENERATED",
          applicableChecks: ["PATH_TRAVERSAL_INDICATOR"],
        },
      ],
      // Intentionally omitting disposableFixturePath & disposableFixtureCanary
    };

    const missingFixRes = await runInputSecuritySuite({
      baseUrl,
      targets: [missingFixtureTarget],
      enabledCategories: ["PATH_TRAVERSAL_INDICATOR"],
      timeoutMs: 3000,
    });

    testAssert(missingFixRes.summary.needsFixture === 1, "Path Traversal (Missing Fixture): Summary records needsFixture === 1");
    const needsFixFinding = missingFixRes.findings.find((f) => f.outcome === "NEEDS_FIXTURE");
    testAssert(Boolean(needsFixFinding), "Path Traversal (Missing Fixture): Emits NEEDS_FIXTURE finding");
    testAssert(
      Boolean(needsFixFinding?.description.includes("disposable test fixture path")),
      "Path Traversal (Missing Fixture): Clear explanation of missing disposable fixture requirement"
    );

    // Test Vulnerable Path Traversal with Configured Disposable Fixture
    const vulnPathTarget: InputTargetEndpoint = {
      operationId: "vulnDocPath",
      method: "GET",
      path: "/api/path/vulnerable",
      queryParams: { file: "default.txt" },
      disposableFixturePath: "safe-traversal-note.txt",
      disposableFixtureCanary: "API_FORGE_SAFE_TRAVERSAL_CANARY_OK",
      inputs: [
        {
          id: "param-file-vuln",
          name: "file",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "default.txt",
          origin: "AUTO_GENERATED",
          applicableChecks: ["PATH_TRAVERSAL_INDICATOR"],
        },
      ],
    };

    const vulnPathRes = await runInputSecuritySuite({
      baseUrl,
      targets: [vulnPathTarget],
      enabledCategories: ["PATH_TRAVERSAL_INDICATOR"],
      timeoutMs: 3000,
    });

    testAssert(vulnPathRes.summary.confirmed === 1, "Path Traversal (Vuln): Confirmed vulnerability === 1");
    const pathVulnFinding = vulnPathRes.findings.find((f) => f.outcome === "CONFIRMED");
    testAssert(Boolean(pathVulnFinding), "Path Traversal (Vuln): Confirmed finding recorded");
    testAssert(pathVulnFinding?.evidence.includes("API_FORGE_SAFE_TRAVERSAL_CANARY_OK") === true, "Path Traversal (Vuln): Canary verified in evidence");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 7: LIVE HTTP HEADER INJECTION TESTING
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 7: Live HTTP Header Injection (CRLF) Testing");
    console.log("=======================================================");

    const vulnHdrTarget: InputTargetEndpoint = {
      operationId: "vulnHeader",
      method: "GET",
      path: "/api/header/vulnerable",
      queryParams: { name: "alice" },
      inputs: [
        {
          id: "param-name-hdr",
          name: "name",
          location: "query",
          schemaType: "string",
          required: true,
          sampleValidValue: "alice",
          origin: "AUTO_GENERATED",
          applicableChecks: ["HEADER_INJECTION_INDICATOR"],
        },
      ],
    };

    const vulnHdrRes = await runInputSecuritySuite({
      baseUrl,
      targets: [vulnHdrTarget],
      enabledCategories: ["HEADER_INJECTION_INDICATOR"],
      timeoutMs: 3000,
    });

    testAssert(vulnHdrRes.summary.confirmed === 1, "Header Injection (Vuln): Confirmed header injection === 1");
    const hdrFinding = vulnHdrRes.findings.find((f) => f.outcome === "CONFIRMED");
    testAssert(Boolean(hdrFinding), "Header Injection (Vuln): Confirmed finding recorded");
    testAssert(
      hdrFinding?.evidence.includes("X-Forge-Injected") === true,
      "Header Injection (Vuln): Response header reflection recorded in evidence"
    );

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 8: LIVE JSON PARSER CONFUSION & PROTOTYPE POLLUTION TESTING
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 8: Live JSON Parser Confusion & Prototype Pollution");
    console.log("=======================================================");

    const vulnParserTarget: InputTargetEndpoint = {
      operationId: "vulnParser",
      method: "POST",
      path: "/api/parser/vulnerable",
      confirmedMutationApproved: true,
      body: { name: "test_entity" },
      inputs: [
        {
          id: "body-entity-name",
          name: "name",
          location: "body",
          schemaType: "string",
          required: true,
          sampleValidValue: "test_entity",
          origin: "AUTO_GENERATED",
          applicableChecks: ["PARSER_CONFUSION"],
        },
      ],
    };

    const vulnParserRes = await runInputSecuritySuite({
      baseUrl,
      targets: [vulnParserTarget],
      enabledCategories: ["PARSER_CONFUSION"],
      confirmedMutationApproved: true,
      timeoutMs: 3000,
    });

    testAssert(vulnParserRes.success === true, "Parser Confusion: Suite completed");
    testAssert(vulnParserRes.summary.confirmed >= 1, "Parser Confusion: Confirmed prototype pollution / property merge vulnerability");
    const protoFinding = vulnParserRes.findings.find((f) => f.outcome === "CONFIRMED");
    testAssert(Boolean(protoFinding), "Parser Confusion: Prototype pollution finding captured");
    testAssert(protoFinding?.title.includes("Prototype") === true, "Parser Confusion: Clear prototype pollution title");

    // ─────────────────────────────────────────────────────────────────────────────
    // SECTION 9: ARCHITECTURAL GENERALIZATION & ANTI-HARDCODING INVARIANTS
    // ─────────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("SECTION 9: Architectural Generalization & Safety Invariants");
    console.log("=======================================================");

    const engineCode = fs.readFileSync(path.join(process.cwd(), "src/lib/security/input-engine.ts"), "utf-8");
    const sigCode = fs.readFileSync(path.join(process.cwd(), "src/lib/security/input-signatures.ts"), "utf-8");
    const discCode = fs.readFileSync(path.join(process.cwd(), "src/lib/security/input-discovery.ts"), "utf-8");

    // Check anti-hardcoding
    testAssert(!engineCode.includes("library_books") && !engineCode.includes("book_id"), "Anti-Hardcoding: input-engine.ts has no Library API target hardcoding");
    testAssert(!sigCode.includes("library_books") && !sigCode.includes("book_id"), "Anti-Hardcoding: input-signatures.ts has no target-specific hardcoding");
    testAssert(!discCode.includes("library_books") && !discCode.includes("book_id"), "Anti-Hardcoding: input-discovery.ts has no target-specific hardcoding");

    // Check strict transport safety invariants in mutation outputs
    const allTraversalMutations = getSafePathTraversalMutations("sample.txt");
    const anySystemFiles = allTraversalMutations.some((m) =>
      String(m.mutatedValue).includes("/etc/passwd") ||
      String(m.mutatedValue).includes("/etc/shadow") ||
      String(m.mutatedValue).toLowerCase().includes("c:\\windows\\system32")
    );
    testAssert(!anySystemFiles, "Safety Invariant: Mutation outputs contain no /etc/passwd, shadow, or system directory probes");
    testAssert(!sigCode.includes("rm -rf") && !sigCode.includes("del /f"), "Safety Invariant: No destructive OS commands");

    // Pre-execution planned checks in suite response
    testAssert(Array.isArray(vulnParserRes.plannedChecks), "Section 4: Suite response includes plannedChecks array");
    testAssert(vulnParserRes.plannedChecks!.length > 0, "Section 4: Planned checks populated for execution");

  } finally {
    server.close();
  }

  console.log("\n=======================================================");
  console.log(`PHASE 3D-B ADVANCED INPUT SECURITY TESTS COMPLETE`);
  console.log(`TOTAL ASSERTIONS: ${totalAssertions}, PASSED: ${passedAssertions}, FAILED: 0`);
  console.log("=======================================================");
}

runAdvancedInputSecurityTests().catch((err) => {
  console.error("Test execution failed:", err);
  process.exit(1);
});
