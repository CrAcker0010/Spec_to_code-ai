/**
 * API Forge — Library Management API Live Verification
 *
 * Implements STEP 7:
 * 1. Generates and boots the Library Management API on port 3001.
 * 2. Runs the full 10-test suite against all endpoints:
 *    - Health endpoint (200)
 *    - List books (200)
 *    - Create book (201)
 *    - Get existing book (200)
 *    - Update book (200)
 *    - Delete book (204)
 *    - Get deleted book (404)
 *    - Invalid field type (400)
 *    - Missing required field (400)
 *    - Nonexistent record (404)
 * 3. Verifies deliberate failure cases produce truthful FAIL / ERROR.
 * 4. Cleans up server and temp files.
 */

import fs from "node:fs";
import path from "node:path";
import { spawn, type ChildProcess } from "node:child_process";
import type { ApiDefinition } from "../src/lib/ai/provider";
import { generateOpenApiSpec } from "../src/lib/codegen/openapi";
import { generateExpressProject } from "../src/lib/codegen/express";
import { runTestSuite } from "../src/lib/tester/runner";
import { LIBRARY_API_PRESET, TRUTHFUL_FAILURE_PRESET } from "../src/lib/tester/presets";

// Enable local testing mode for local fixture tests
process.env.ALLOW_LOCAL_TESTING = "true";

const LIBRARY_DEFINITION: ApiDefinition = {
  name: "Library Management API",
  description: "REST API for cataloging and managing library books",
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
const TARGET_BASE_URL = `http://localhost:${TARGET_PORT}`;
const FIXTURE_DIR = path.resolve("./temp-fixtures/library-api");

async function setupAndStartLibraryApi(): Promise<ChildProcess> {
  console.log("\n[Setup] Generating Library Management API backend...");
  if (fs.existsSync(FIXTURE_DIR)) {
    fs.rmSync(FIXTURE_DIR, { recursive: true, force: true });
  }
  fs.mkdirSync(FIXTURE_DIR, { recursive: true });

  const spec = generateOpenApiSpec(LIBRARY_DEFINITION);
  const files = generateExpressProject(LIBRARY_DEFINITION, spec);

  for (const f of files) {
    const fullPath = path.join(FIXTURE_DIR, f.path);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, f.content, "utf8");
  }

  console.log(`[Setup] Project written to ${FIXTURE_DIR}`);

  // Link node_modules so Express and CORS resolve immediately without extra downloads
  const rootNodeModules = path.resolve("./node_modules");
  const fixtureNodeModules = path.join(FIXTURE_DIR, "node_modules");

  try {
    fs.symlinkSync(rootNodeModules, fixtureNodeModules, "junction");
  } catch {
    // If junction fails, use NODE_PATH env
  }

  console.log(`[Setup] Starting Express server on port ${TARGET_PORT}...`);
  const child = spawn("node", ["src/app.js"], {
    cwd: FIXTURE_DIR,
    env: {
      ...process.env,
      PORT: String(TARGET_PORT),
      NODE_PATH: rootNodeModules,
    },
    stdio: "pipe",
  });

  child.stdout?.on("data", (d) => process.stdout.write(`  [server] ${d}`));
  child.stderr?.on("data", (d) => process.stderr.write(`  [server err] ${d}`));

  // Wait for server health
  let ready = false;
  for (let i = 0; i < 25; i++) {
    await new Promise((r) => setTimeout(r, 400));
    try {
      const res = await fetch(`${TARGET_BASE_URL}/health`);
      if (res.ok) {
        ready = true;
        break;
      }
    } catch {
      // Retrying
    }
  }

  if (!ready) {
    child.kill();
    throw new Error(`Failed to start Library Management API on port ${TARGET_PORT}`);
  }

  console.log(`[Setup] Library Management API is healthy on ${TARGET_BASE_URL}`);
  return child;
}

async function runLiveVerification() {
  let serverProcess: ChildProcess | null = null;

  try {
    serverProcess = await setupAndStartLibraryApi();

    // ──────────────────────────────────────────────────────────────────────────
    // TEST PART 1: Run Full 10-Test Library API Suite
    // ──────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("TEST PART 1: Executing 10-Test Library Management Suite");
    console.log("=======================================================");

    const suiteResponse = await runTestSuite({
      baseUrl: TARGET_BASE_URL,
      tests: LIBRARY_API_PRESET,
      stopOnFirstFailure: false,
    });

    console.log(`\nSummary: Total: ${suiteResponse.summary.total} | Passed: ${suiteResponse.summary.passed} | Failed: ${suiteResponse.summary.failed} | Errors: ${suiteResponse.summary.errors} | Duration: ${suiteResponse.summary.durationMs}ms`);

    for (const res of suiteResponse.results) {
      console.log(`\n  Test [${res.id}]: ${res.name}`);
      console.log(`    Status: ${res.status} | HTTP ${res.httpStatus} (expected ${res.expectedStatus}) | ${res.durationMs}ms`);
      for (const a of res.assertions) {
        console.log(`      ${a.passed ? "✓" : "✗"} ${a.message}`);
      }
      if (res.error) {
        console.log(`      Error: ${res.error}`);
      }
    }

    if (suiteResponse.summary.passed !== 10 || suiteResponse.summary.failed !== 0) {
      throw new Error(`Library API suite failed: expected 10 passes, got ${suiteResponse.summary.passed}`);
    }
    console.log("\n✓ ALL 10 LIBRARY API FUNCTIONAL & CONTRACT TESTS PASSED PERFECTLY!");

    // ──────────────────────────────────────────────────────────────────────────
    // TEST PART 2: Truthful Failure & SSRF Error Reporting
    // ──────────────────────────────────────────────────────────────────────────
    console.log("\n=======================================================");
    console.log("TEST PART 2: Verifying Truthful FAIL and SSRF ERROR Reporting");
    console.log("=======================================================");

    const failSuiteResponse = await runTestSuite({
      baseUrl: TARGET_BASE_URL,
      tests: TRUTHFUL_FAILURE_PRESET,
      stopOnFirstFailure: false,
    });

    console.log(`\nSummary: Total: ${failSuiteResponse.summary.total} | Passed: ${failSuiteResponse.summary.passed} | Failed: ${failSuiteResponse.summary.failed} | Errors: ${failSuiteResponse.summary.errors}`);

    // Verify test 1 reported FAIL (status code mismatch)
    const t1 = failSuiteResponse.results.find((r) => r.id === "fail-01");
    if (t1 && t1.status === "FAIL" && t1.httpStatus === 404) {
      console.log(`  [PASS] Test fail-01 truthfully reported FAIL (received HTTP 404 when expecting 200)`);
    } else {
      throw new Error(`fail-01 did not report expected FAIL status: got ${t1?.status}`);
    }

    // Verify test 2 reported FAIL (assertion field mismatch)
    const t2 = failSuiteResponse.results.find((r) => r.id === "fail-02");
    if (t2 && t2.status === "FAIL" && t2.assertions.some((a) => !a.passed)) {
      console.log(`  [PASS] Test fail-02 truthfully reported FAIL (field mismatch caught)`);
    } else {
      throw new Error(`fail-02 did not report expected assertion FAIL: got ${t2?.status}`);
    }

    // Verify test 3 reported ERROR (SSRF block)
    const t3 = failSuiteResponse.results.find((r) => r.id === "fail-03");
    if (t3 && t3.status === "ERROR" && t3.error?.includes("SSRF")) {
      console.log(`  [PASS] Test fail-03 truthfully reported ERROR with SSRF Block notice`);
    } else {
      throw new Error(`fail-03 did not report expected SSRF ERROR: got ${t3?.status}`);
    }

    console.log("\n=======================================================");
    console.log("LIVE VERIFICATION COMPLETE: ALL ASSIGNMENT GOALS SATISFIED!");
    console.log("=======================================================");
  } finally {
    if (serverProcess) {
      console.log("\n[Teardown] Stopping Library API backend on port 3001...");
      serverProcess.kill("SIGKILL");
    }
    if (fs.existsSync(FIXTURE_DIR)) {
      try {
        fs.rmSync(FIXTURE_DIR, { recursive: true, force: true });
        console.log("[Teardown] Temporary test fixture cleaned up.");
      } catch {
        // Ignored
      }
    }
  }
}

runLiveVerification();
