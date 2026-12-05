/**
 * API Forge — FullStack Test Generator
 *
 * Generates automated tests for both Frontend (Vitest) and End-to-End (Playwright):
 * - Frontend Unit Tests (Component rendering, form validation, error states)
 * - Playwright End-to-End Workflows (Create, verify, reload persistence, delete)
 * - Derived directly from validated FullStackDefinition
 */

import type { FullStackDefinition, FullStackEntity, UserWorkflow } from "./types";
import type { GeneratedFile } from "@/lib/codegen/express";

function toPascal(s: string): string {
  return s
    .replace(/[_-]/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .replace(/\s+/g, "");
}

// ── 1. Frontend Unit Tests Generator ──────────────────────────────────────────

function generateFrontendUnitTest(def: FullStackDefinition): string {
  const primaryEntity = def.entities[0];
  const typeName = toPascal(primaryEntity.singularName);
  const pluralPascal = toPascal(primaryEntity.name);
  const requiredField = primaryEntity.fields.find((f) => f.required && !f.isIdentity);
  const fieldName = requiredField?.name || primaryEntity.fields[1]?.name || "title";

  return `import { describe, it, expect, vi } from "vitest";
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { Dashboard } from "../../frontend/src/pages/Dashboard";
import { ${pluralPascal}List } from "../../frontend/src/pages/${pluralPascal}List";
import { Create${typeName} } from "../../frontend/src/pages/Create${typeName}";
import * as api from "../../frontend/src/api/client";

// Mock API client for isolated component unit testing
vi.mock("../../frontend/src/api/client", () => ({
  list${pluralPascal}: vi.fn().mockResolvedValue([
    {
      ${primaryEntity.identityField}: "mock-id-1",
      ${fieldName}: "Mock Test Item",
    },
  ]),
  create${typeName}: vi.fn().mockImplementation((data) => Promise.resolve({
    ${primaryEntity.identityField}: "new-mock-id",
    ...data,
  })),
  delete${typeName}: vi.fn().mockResolvedValue(undefined),
}));

describe("Frontend Component Suite: ${def.name}", () => {
  it("renders the Dashboard overview with metric cards", async () => {
    const onNavigate = vi.fn();
    render(<Dashboard onNavigate={onNavigate} />);
    expect(screen.getByText("${def.name}")).toBeDefined();
    expect(screen.getByText("${primaryEntity.displayName}")).toBeDefined();
  });

  it("renders ${primaryEntity.displayName} data table with loaded records", async () => {
    const onNavigate = vi.fn();
    const onNotify = vi.fn();
    render(<${pluralPascal}List onNavigate={onNavigate} onNotify={onNotify} />);

    await waitFor(() => {
      expect(screen.getByText("Mock Test Item")).toBeDefined();
    });
  });

  it("validates form fields and prevents empty submission of required fields", async () => {
    const onNavigate = vi.fn();
    const onNotify = vi.fn();
    render(<Create${typeName} onNavigate={onNavigate} onNotify={onNotify} />);

    const submitBtn = screen.getByTestId("submit-form-button");
    fireEvent.click(submitBtn);

    // Form should not call api.create${typeName} with empty payload
    expect(api.create${typeName}).not.toHaveBeenCalledWith({});
  });
});
`;
}

// ── 2. Playwright End-to-End Workflow Generator ───────────────────────────────

function generatePlaywrightTest(def: FullStackDefinition): string {
  const primaryEntity = def.entities[0];
  const pluralName = primaryEntity.name;
  const singularPascal = toPascal(primaryEntity.singularName);
  const requiredField = primaryEntity.fields.find((f) => f.required && !f.isIdentity);
  const testInputName = requiredField?.name || primaryEntity.fields[1]?.name || "title";
  const uniqueTestVal = `E2E Automated ${singularPascal} \${Date.now()}`;

  return `import { test, expect } from "@playwright/test";

test.describe("Full-Stack End-to-End Workflow: ${def.name}", () => {
  test("complete user journey: navigate, create record, verify table, test reload persistence, and delete", async ({ page }) => {
    // 1. Visit root dashboard
    await page.goto("/");
    await expect(page.locator("h1")).toContainText("${def.name}");

    // 2. Navigate to resource list
    await page.click('button:has-text("${primaryEntity.displayName}")');
    await expect(page).toHaveURL(new RegExp("/${pluralName}"));

    // 3. Open Create Form
    await page.click('[data-testid="create-new-button"]');
    await expect(page).toHaveURL(new RegExp("/${pluralName}/create"));

    // 4. Fill required form field
    const inputSelector = '[data-testid="input-${testInputName}"]';
    await page.waitForSelector(inputSelector);
    const testValue = "${uniqueTestVal}";
    await page.fill(inputSelector, testValue);

    // 5. Submit form
    await page.click('[data-testid="submit-form-button"]');

    // 6. Verify redirected back to list and new record appears
    await page.waitForURL(new RegExp("/${pluralName}$"));
    await expect(page.locator("table")).toContainText(testValue);

    // 7. Reload page to verify SQLite disk persistence
    await page.reload();
    await expect(page.locator("table")).toContainText(testValue);

    // 8. Delete the created disposable test record
    const row = page.locator("tr", { hasText: testValue });
    await row.locator('[data-testid="delete-button"]').click();

    // 9. Confirm deletion dialog
    await page.click('[data-testid="confirm-delete-button"]');

    // 10. Verify record is removed from table
    await expect(page.locator("table")).not.toContainText(testValue);
  });

  test("negative validation: rejects invalid or empty submissions", async ({ page }) => {
    await page.goto("/${pluralName}/create");
    await page.click('[data-testid="submit-form-button"]');
    // Verify user remains on create page due to validation rejection
    await expect(page).toHaveURL(new RegExp("/${pluralName}/create"));
  });
});
`;
}

function generatePlaywrightConfig(): string {
  return `import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./tests/e2e",
  timeout: 30000,
  expect: {
    timeout: 5000,
  },
  fullyParallel: false,
  reporter: "list",
  use: {
    baseURL: process.env.FRONTEND_URL || "http://localhost:5173",
    trace: "on-first-retry",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  webServer: [
    {
      command: "node backend/src/app.js",
      port: 3001,
      reuseExistingServer: !process.env.CI,
    },
    {
      command: "npm run dev --prefix frontend",
      port: 5173,
      reuseExistingServer: !process.env.CI,
    },
  ],
});
`;
}

// ── Master Test Generator Entry ───────────────────────────────────────────────

export function generateTestProject(def: FullStackDefinition): GeneratedFile[] {
  const files: GeneratedFile[] = [];

  // Frontend unit tests
  files.push({
    path: "tests/frontend/components.test.tsx",
    content: generateFrontendUnitTest(def),
  });

  // End-to-end Playwright tests
  files.push({
    path: "tests/e2e/workflow.spec.ts",
    content: generatePlaywrightTest(def),
  });

  // Playwright configuration
  files.push({
    path: "playwright.config.ts",
    content: generatePlaywrightConfig(),
  });

  return files;
}
