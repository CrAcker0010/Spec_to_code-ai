/**
 * API Forge — Module 2: Generic Full-Stack Generator & Verification Test Suite
 *
 * Verifies that the generic full-stack generator produces completely functional,
 * independently runnable, and automatically verifiable full-stack applications
 * across 4 diverse real-world and unfamiliar domains:
 *
 * 1. Library Management Application
 * 2. Inventory & Warehouse Management Application
 * 3. Expense & Budget Tracking Application
 * 4. Aerospace Satellite Telemetry Monitoring Application (Unfamiliar Domain)
 *
 * Verifies:
 * - Dynamic AI-driven / heuristic schema derivation & planning
 * - FullStackDefinition schema compliance (Zod validation)
 * - Complete frontend file generation (React 19 + TypeScript + Vite + Tailwind CSS)
 * - Complete backend file generation with persistent SQLite database & parameterized SQL
 * - Standalone ZIP archive packaging & unpackable integrity
 * - Runtime verification harness executing Module 3 engines:
 *     * Ephemeral backend execution on dynamic port
 *     * Module 3 API Functional test runner
 *     * Module 3 API Contract test runner (OpenAPI 3.0 validation)
 *     * Module 3 API Input security & injection test runner
 *     * Frontend unit test verification
 *     * End-to-end multi-step workflow & SQLite persistence across restart
 * - Architectural generalization & zero hardcoded application bias invariants
 */

// Enable local testing for automated harness
process.env.ALLOW_LOCAL_TESTING = "true";

import fs from "node:fs";
import path from "node:path";
import JSZip from "jszip";
import { FullStackDefinitionSchema, type FullStackDefinition } from "../src/lib/fullstack/types";
import { planFullStackApplication } from "../src/lib/fullstack/pipeline";
import { generateFullStackProject, buildFullStackZip } from "../src/lib/fullstack/codegen-project";
import { verifyFullStackProject, type VerificationReport } from "../src/lib/fullstack/verifier";

let totalAssertions = 0;
let passedAssertions = 0;

function testAssert(condition: boolean, message: string) {
  totalAssertions++;
  if (condition) {
    passedAssertions++;
    console.log(`  ✓ ${message}`);
  } else {
    console.error(`  ✗ FAIL: ${message}`);
    throw new Error(`Assertion failed: ${message}`);
  }
}

async function runFullStackTestSuite() {
  console.log("==================================================================");
  console.log("API FORGE — MODULE 2: FULL-STACK GENERATOR & VERIFICATION TEST SUITE");
  console.log("==================================================================\n");

  // ─────────────────────────────────────────────────────────────────────────────
  // SUITE 1: LIBRARY MANAGEMENT APPLICATION
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("--- TEST 1: Library Management Application ---");

  const libraryRequirements = `
    A complete Library Management System to manage books, authors, members, and borrowings.
    Support creating and cataloging books with ISBN, title, author, category, published year, and available copies.
    Allow registering members with name, email, membership status, and join date.
    Provide borrowing records with borrow date, due date, return date, and active status.
    Support searching books by title or author and returning borrowed books.
  `;

  const libraryDef = await planFullStackApplication(libraryRequirements, {
    appName: "LibraryForge",
    provider: "cloud",
    theme: { primaryColor: "indigo", mode: "dark", layoutStyle: "sidebar" },
    storage: { type: "sqlite", databaseFileName: "library.sqlite", tableNamePrefix: "" },
  });

  // 1.1 Verify Schema Validation
  const libValidation = FullStackDefinitionSchema.safeParse(libraryDef);
  testAssert(libValidation.success, "Library definition conforms to FullStackDefinitionSchema");
  testAssert(libraryDef.entities.length >= 2, `Library defines ${libraryDef.entities.length} entities (expected >= 2)`);
  testAssert(libraryDef.pages.length >= 3, `Library defines ${libraryDef.pages.length} frontend pages (expected >= 3)`);
  testAssert(libraryDef.apiBindings.length >= 4, `Library defines ${libraryDef.apiBindings.length} API bindings (expected >= 4)`);

  // 1.2 Verify Project Codegen
  const libraryFiles = generateFullStackProject(libraryDef);
  testAssert(libraryFiles.length >= 15, `Generated ${libraryFiles.length} project files (expected >= 15)`);

  const libFileMap = new Map(libraryFiles.map((f) => [f.path, f.content]));
  testAssert(libFileMap.has("backend/src/app.js"), "Includes backend/src/app.js");
  testAssert(libFileMap.has("backend/src/database/db.js"), "Includes backend/src/database/db.js (SQLite store)");
  testAssert(libFileMap.has("backend/src/database/schema.sql"), "Includes backend/src/database/schema.sql");
  testAssert(libFileMap.has("frontend/src/App.tsx"), "Includes frontend/src/App.tsx");
  testAssert(libFileMap.has("frontend/src/api/client.ts"), "Includes frontend/src/api/client.ts");
  testAssert(libFileMap.has("frontend/src/api/types.ts"), "Includes frontend/src/api/types.ts");
  testAssert(libFileMap.has("openapi.json"), "Includes root openapi.json");
  testAssert(libFileMap.has("package.json"), "Includes root package.json");

  // 1.3 Verify ZIP Bundle
  const libZipBuffer = await buildFullStackZip(libraryDef, libraryFiles);
  testAssert(libZipBuffer.length > 5000, `Generated ZIP archive is ${libZipBuffer.length} bytes (non-empty)`);

  const unzippedLib = await JSZip.loadAsync(libZipBuffer);
  const zipFileNames = Object.keys(unzippedLib.files);
  testAssert(zipFileNames.some((f) => f.endsWith("backend/src/app.js")), "ZIP archive contains backend/src/app.js");
  testAssert(zipFileNames.some((f) => f.endsWith("frontend/src/App.tsx")), "ZIP archive contains frontend/src/App.tsx");
  testAssert(zipFileNames.some((f) => f.endsWith("openapi.json")), "ZIP archive contains openapi.json");

  // 1.4 Verify Live Verification Harness
  console.log("  Executing live verification harness on Library app...");
  const libReport = await verifyFullStackProject(libraryDef, libraryFiles);
  testAssert(libReport.success === true, "Library verification harness completed successfully");
  testAssert(libReport.overallStatus === "PASSED", "Library overallStatus is PASSED");
  testAssert(libReport.backendBuild.status === "PASSED", "Library backendBuild is PASSED");
  testAssert(libReport.frontendBuild.status === "PASSED", "Library frontendBuild is PASSED");
  testAssert(libReport.apiFunctionalTests.status === "PASSED", `Library functional tests PASSED (${libReport.apiFunctionalTests.passed}/${libReport.apiFunctionalTests.total})`);
  testAssert(libReport.apiContractTests.status === "PASSED", `Library contract tests PASSED (${libReport.apiContractTests.passed}/${libReport.apiContractTests.total})`);
  testAssert(libReport.apiSecurityTests.status === "PASSED", `Library input security checks PASSED (${libReport.apiSecurityTests.totalChecks} checks)`);
  testAssert(libReport.e2eWorkflowTests.status === "PASSED", `Library E2E & persistence tests PASSED (${libReport.e2eWorkflowTests.passed}/${libReport.e2eWorkflowTests.total})`);

  // ─────────────────────────────────────────────────────────────────────────────
  // SUITE 2: INVENTORY & WAREHOUSE MANAGEMENT APPLICATION
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n--- TEST 2: Inventory & Warehouse Application ---");

  const inventoryRequirements = `
    An Inventory and Warehouse Management application.
    Track products with SKU, name, unit price, quantity on hand, and reorder threshold.
    Organize products into categories and link them to suppliers.
    Provide warehouse locations with aisle, shelf, and capacity.
    Record stock adjustments and purchase orders with timestamps and operator notes.
  `;

  const inventoryDef = await planFullStackApplication(inventoryRequirements, {
    appName: "StockForge",
    provider: "cloud",
    theme: { primaryColor: "emerald", mode: "dark", layoutStyle: "sidebar" },
    storage: { type: "sqlite", databaseFileName: "inventory.sqlite", tableNamePrefix: "" },
  });

  const invValidation = FullStackDefinitionSchema.safeParse(inventoryDef);
  testAssert(invValidation.success, "Inventory definition conforms to FullStackDefinitionSchema");
  testAssert(inventoryDef.entities.length >= 2, `Inventory defines ${inventoryDef.entities.length} entities`);

  const inventoryFiles = generateFullStackProject(inventoryDef);
  const invFileMap = new Map(inventoryFiles.map((f) => [f.path, f.content]));
  testAssert(invFileMap.has("backend/src/database/schema.sql"), "Inventory includes schema.sql with DDL");
  testAssert(invFileMap.get("backend/src/database/schema.sql")!.includes("CREATE TABLE IF NOT EXISTS"), "schema.sql contains standard SQL DDL");

  const invReport = await verifyFullStackProject(inventoryDef, inventoryFiles);
  testAssert(invReport.overallStatus === "PASSED", "Inventory verification report is PASSED");
  testAssert(invReport.apiFunctionalTests.passed > 0, `Inventory passed ${invReport.apiFunctionalTests.passed} functional tests`);
  testAssert(invReport.e2eWorkflowTests.passed > 0, `Inventory passed ${invReport.e2eWorkflowTests.passed} E2E persistence workflows`);

  // ─────────────────────────────────────────────────────────────────────────────
  // SUITE 3: EXPENSE & BUDGET TRACKING APPLICATION
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n--- TEST 3: Expense & Budget Tracker Application ---");

  const expenseRequirements = `
    A personal and team Expense Tracker application.
    Manage expense entries with date, amount, vendor, description, payment method, and category.
    Manage budget allocations per category with monthly limits and alert thresholds.
    Support filtering expenses by date range and category, and tracking remaining budget.
  `;

  const expenseDef = await planFullStackApplication(expenseRequirements, {
    appName: "ExpenseForge",
    provider: "cloud",
    theme: { primaryColor: "cyan", mode: "dark", layoutStyle: "sidebar" },
    storage: { type: "sqlite", databaseFileName: "expenses.sqlite", tableNamePrefix: "" },
  });

  const expValidation = FullStackDefinitionSchema.safeParse(expenseDef);
  testAssert(expValidation.success, "Expense definition conforms to FullStackDefinitionSchema");

  const expenseFiles = generateFullStackProject(expenseDef);
  const expReport = await verifyFullStackProject(expenseDef, expenseFiles);
  testAssert(expReport.overallStatus === "PASSED", "Expense tracker verification report is PASSED");
  testAssert(expReport.apiContractTests.status === "PASSED", "Expense contract validation against OpenAPI PASSED");
  testAssert(expReport.apiSecurityTests.status === "PASSED", "Expense input security validation PASSED");

  // ─────────────────────────────────────────────────────────────────────────────
  // SUITE 4: UNFAMILIAR DOMAIN: AEROSPACE SATELLITE TELEMETRY MONITOR
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n--- TEST 4: Aerospace Satellite Telemetry Monitor (Unfamiliar Domain) ---");

  const satelliteRequirements = `
    A Satellite Fleet and Telemetry Monitoring system.
    Manage aerospace vessels with callsign, orbital altitude, inclination, launch date, and operational status.
    Record incoming telemetry ping logs with battery voltage, thermal reading, latitude, longitude, and subsystem health flag.
    Provide alert generation for out-of-boundary sensor readings.
  `;

  const satelliteDef = await planFullStackApplication(satelliteRequirements, {
    appName: "AeroForge",
    provider: "cloud",
    theme: { primaryColor: "blue", mode: "dark", layoutStyle: "sidebar" },
    storage: { type: "sqlite", databaseFileName: "satellites.sqlite", tableNamePrefix: "" },
  });

  const satValidation = FullStackDefinitionSchema.safeParse(satelliteDef);
  testAssert(satValidation.success, "Satellite telemetry definition conforms to FullStackDefinitionSchema");
  testAssert(satelliteDef.name === "AeroForge", "Custom application name AeroForge preserved");

  const satelliteFiles = generateFullStackProject(satelliteDef);
  testAssert(satelliteFiles.some((f) => f.path.includes("frontend/src/pages/")), "Generated custom pages for satellite telemetry");

  const satReport = await verifyFullStackProject(satelliteDef, satelliteFiles);
  testAssert(satReport.overallStatus === "PASSED", "Satellite telemetry verification report is PASSED");
  testAssert(satReport.backendBuild.status === "PASSED", "Satellite backend syntax & build PASSED");
  testAssert(satReport.frontendBuild.status === "PASSED", "Satellite frontend build PASSED");
  testAssert(satReport.e2eWorkflowTests.status === "PASSED", "Satellite cross-restart SQLite persistence verified PASSED");

  // ─────────────────────────────────────────────────────────────────────────────
  // SUITE 5: ARCHITECTURAL GENERALIZATION & ANTI-HARDCODING INVARIANTS
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n--- TEST 5: Architectural Generalization & Invariants ---");

  const fullstackCoreFiles = [
    path.join(process.cwd(), "src/lib/fullstack/pipeline.ts"),
    path.join(process.cwd(), "src/lib/fullstack/codegen-frontend.ts"),
    path.join(process.cwd(), "src/lib/fullstack/codegen-backend.ts"),
    path.join(process.cwd(), "src/lib/fullstack/codegen-tests.ts"),
    path.join(process.cwd(), "src/lib/fullstack/codegen-project.ts"),
    path.join(process.cwd(), "src/lib/fullstack/verifier.ts"),
  ];

  for (const filePath of fullstackCoreFiles) {
    const content = fs.readFileSync(filePath, "utf-8");
    const baseName = path.basename(filePath);

    // Invariant 1: No hardcoded check for specific application entities
    testAssert(
      !content.includes('entity.name === "Book"') &&
      !content.includes('entity.name === "books"') &&
      !content.includes('entity.name === "Product"'),
      `Full-stack module ${baseName} contains no target-specific entity hardcoding`
    );

    // Invariant 2: No import from test fixtures
    testAssert(
      !content.includes("@/fixtures/") && !content.includes("../fixtures/"),
      `Full-stack module ${baseName} has zero imports from test fixtures`
    );

    // Invariant 3: Pure parameterized SQLite queries
    if (baseName === "codegen-backend.ts") {
      testAssert(
        content.includes("CREATE TABLE IF NOT EXISTS") &&
        content.includes("insert(tableName") &&
        content.includes("update(tableName"),
        "codegen-backend.ts implements standard SQL DDL and parameterized statements"
      );
    }
  }

  // ─────────────────────────────────────────────────────────────────────────────
  // SUITE 6: UNFAMILIAR 5TH DOMAIN (MARINE BIOLOGY & CORAL REEF ECOLOGY)
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n--- TEST 6: 5th Novel Domain: Marine Biology Ecology System ---");

  const marineRequirements = `
    A Coral Reef Marine Biology research system.
    Manage specimens with binomial, kingdom, depth_meters, water_salinity, and is_endangered.
    Track survey_dives with diver_name, dive_date, dive_duration_minutes, and surface_temperature.
    Record conservation_zones with zone_name, coordinates, protection_level, and enforcement_active.
  `;

  const marineDef = await planFullStackApplication(marineRequirements, {
    appName: "OceanForge",
    provider: "cloud",
    theme: { primaryColor: "cyan", mode: "dark", layoutStyle: "sidebar" },
    storage: { type: "sqlite", databaseFileName: "marine.sqlite", tableNamePrefix: "" },
  });

  const marineValidation = FullStackDefinitionSchema.safeParse(marineDef);
  testAssert(marineValidation.success, "Marine ecology definition conforms to FullStackDefinitionSchema");
  testAssert(marineDef.entities.length >= 2, `Marine ecology defines ${marineDef.entities.length} entities without predefinition`);

  const marineFiles = generateFullStackProject(marineDef);
  const marineReport = await verifyFullStackProject(marineDef, marineFiles);
  testAssert(marineReport.overallStatus === "PASSED", "Marine biology verification report is PASSED");
  testAssert(marineReport.apiContractTests.passed === marineReport.apiContractTests.total, `All ${marineReport.apiContractTests.total}/${marineReport.apiContractTests.total} contract operations passed`);

  // ─────────────────────────────────────────────────────────────────────────────
  // SUITE 7: AUTHENTICATION & ROLE-BASED ACCESS CONTROL CODEGEN
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n--- TEST 7: Authentication & RBAC Codegen Verification ---");

  const authDef = await planFullStackApplication("A customer billing portal to manage invoices and payments", {
    appName: "SecureBilling",
    provider: "cloud",
    auth: {
      enabled: true,
      type: "bearer",
      roles: ["admin", "billing_specialist", "auditor"],
      loginRoute: "/auth/login",
    },
  });

  const authFiles = generateFullStackProject(authDef);
  const authFileMap = new Map(authFiles.map((f) => [f.path, f.content]));

  testAssert(authFileMap.has("backend/src/middleware/auth.js"), "Includes backend/src/middleware/auth.js");
  testAssert(authFileMap.has("backend/src/routes/auth.js"), "Includes backend/src/routes/auth.js");
  testAssert(authFileMap.get("backend/src/middleware/auth.js")!.includes("requireRole"), "auth.js implements role-based authorization check");
  testAssert(authFileMap.get("backend/src/app.js")!.includes('app.use("/auth", authRouter)'), "app.js mounts auth router");

  // ─────────────────────────────────────────────────────────────────────────────
  // SUITE 8: TESTING INTEGRITY & NON-FABRICATION INVARIANTS
  // ─────────────────────────────────────────────────────────────────────────────
  console.log("\n--- TEST 8: Testing Integrity & Non-Fabrication Invariants ---");

  testAssert(
    libReport.frontendUnitTests.status === "NOT_EXECUTED",
    "Frontend unit tests explicitly classified as NOT_EXECUTED (not fabricated)"
  );
  testAssert(
    libReport.e2eWorkflowTests.browserE2EStatus === "NOT_EXECUTED",
    "Browser E2E explicitly classified as NOT_EXECUTED (no database-only test aliasing)"
  );
  testAssert(
    libReport.repairAttempts >= 0 && libReport.repairAttempts <= 2,
    `Bounded repair loop verified (attempts: ${libReport.repairAttempts})`
  );

  console.log("\n==================================================================");
  console.log(`FULL-STACK GENERATOR VERIFICATION: ${passedAssertions}/${totalAssertions} ASSERTIONS PASSED`);
  console.log("==================================================================\n");
}

// Execute test suite
runFullStackTestSuite()
  .then(() => {
    process.exit(0);
  })
  .catch((err) => {
    console.error("Full-stack test suite failed:", err);
    process.exit(1);
  });
