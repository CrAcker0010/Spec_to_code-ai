/**
 * API Forge — Test Runner Engine
 *
 * Executes individual test cases and bounded test suites:
 * - Dynamic context variable interpolation (e.g. {{id}} from prior CREATE steps)
 * - Destructive action gating (requires confirmedDestructive = true)
 * - Error isolation and categorization (PASS, FAIL, ERROR, SKIPPED)
 * - Sequential execution with optional stopOnFirstFailure
 */

import type { TestCase, TestResult, TestSuiteRequest, TestSuiteResponse, TestSuiteSummary } from "./types";
import { executeSecureRequest, type TransportResponse } from "./transport";
import { evaluateAssertions, getByPath } from "./assertions";

/**
 * Replaces {{variable}} and {variable} placeholders in strings using the session execution context.
 */
function interpolateString(template: string, context: Record<string, string>): string {
  return template
    .replace(/\{\{([a-zA-Z0-9_-]+)\}\}/g, (_, key) => {
      return context[key] !== undefined ? context[key] : `{{${key}}}`;
    })
    .replace(/\{([a-zA-Z0-9_-]+)\}/g, (match, key) => {
      return context[key] !== undefined ? context[key] : match;
    });
}

/**
 * Automatically and generically extracts context variables from a JSON response.
 * Supports:
 * 1. User-configured custom extractions (e.g. { orderId: "data.id", token: "auth.token" })
 * 2. Automatic scanning for common resource identifiers (id, _id, uuid, *Id, *_id)
 * 3. Populating generic "id" and "createdId" fallbacks
 */
export function extractContextVariables(
  responseBody: unknown,
  customExtract?: Record<string, string>,
  existingContext: Record<string, string> = {}
): Record<string, string> {
  const updated = { ...existingContext };
  if (!responseBody || typeof responseBody !== "object") {
    return updated;
  }

  // 1. Process explicit user-configured variable extraction mappings
  if (customExtract) {
    for (const [varName, jsonPath] of Object.entries(customExtract)) {
      const val = getByPath(responseBody, jsonPath);
      if (val !== undefined && val !== null) {
        updated[varName] = String(val);
      }
    }
  }

  // 2. Generic auto-discovery of identifiers from top-level and "data" object
  const candidates: Record<string, unknown>[] = [];
  if (typeof responseBody === "object" && responseBody !== null) {
    candidates.push(responseBody as Record<string, unknown>);
    const nestedData = (responseBody as Record<string, unknown>).data;
    if (nestedData && typeof nestedData === "object" && !Array.isArray(nestedData)) {
      candidates.push(nestedData as Record<string, unknown>);
    }
  }

  for (const obj of candidates) {
    for (const [k, v] of Object.entries(obj)) {
      if (v === undefined || v === null || typeof v === "object") continue;
      const valStr = String(v);
      const lower = k.toLowerCase();

      // Check if key is an identifier
      if (
        lower === "id" ||
        lower === "_id" ||
        lower === "uuid" ||
        lower.endsWith("id") ||
        lower.endsWith("_id")
      ) {
        if (updated[k] === undefined) {
          updated[k] = valStr;
        }
        if (updated["id"] === undefined) {
          updated["id"] = valStr;
        }
        if (updated["createdId"] === undefined) {
          updated["createdId"] = valStr;
        }
      }
    }
  }

  return updated;
}

/**
 * Recursively interpolates context variables into an object or string.
 */
function interpolatePayload(data: unknown, context: Record<string, string>): unknown {
  if (typeof data === "string") {
    return interpolateString(data, context);
  }
  if (Array.isArray(data)) {
    return data.map((item) => interpolatePayload(item, context));
  }
  if (typeof data === "object" && data !== null) {
    const result: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(data)) {
      result[k] = interpolatePayload(v, context);
    }
    return result;
  }
  return data;
}

/**
 * Builds a valid absolute URL from baseUrl and an endpoint path.
 */
export function buildTestUrl(baseUrl: string, endpoint: string): string {
  const cleanBase = baseUrl.trim().replace(/\/+$/, "");
  const cleanEndpoint = endpoint.trim();

  // If endpoint is already a full URL, ensure it starts with http
  if (/^https?:\/\//i.test(cleanEndpoint)) {
    return cleanEndpoint;
  }

  const slash = cleanEndpoint.startsWith("/") ? "" : "/";
  return `${cleanBase}${slash}${cleanEndpoint}`;
}

/**
 * Executes a single test case.
 */
export async function runSingleTest(
  testCase: TestCase,
  baseUrl: string,
  context: Record<string, string> = {}
): Promise<{ result: TestResult; updatedContext: Record<string, string> }> {
  const timestamp = new Date().toISOString();
  const nextContext = { ...context };

  // Check destructive request gate
  if (testCase.isDestructive && !testCase.confirmedDestructive) {
    return {
      result: {
        id: testCase.id,
        name: testCase.name,
        method: testCase.method,
        url: buildTestUrl(baseUrl, testCase.endpoint),
        status: "SKIPPED",
        httpStatus: null,
        expectedStatus: testCase.expectedStatus,
        durationMs: 0,
        assertions: [],
        error: "Test skipped: Destructive operation (DELETE / wipe) requires explicit confirmation.",
        timestamp,
      },
      updatedContext: nextContext,
    };
  }

  // Check if required variable is missing in endpoint
  const interpolatedEndpoint = interpolateString(testCase.endpoint, context);
  if (interpolatedEndpoint.includes("{{")) {
    const missingVar = interpolatedEndpoint.match(/\{\{([a-zA-Z0-9_-]+)\}\}/)?.[1] || "unknown";
    return {
      result: {
        id: testCase.id,
        name: testCase.name,
        method: testCase.method,
        url: buildTestUrl(baseUrl, interpolatedEndpoint),
        status: "SKIPPED",
        httpStatus: null,
        expectedStatus: testCase.expectedStatus,
        durationMs: 0,
        assertions: [],
        error: `Test skipped: Missing required variable "{{${missingVar}}}" from a previous test step.`,
        timestamp,
      },
      updatedContext: nextContext,
    };
  }

  const targetUrl = buildTestUrl(baseUrl, interpolatedEndpoint);

  // Interpolate headers and body
  const interpolatedHeaders: Record<string, string> = {};
  if (testCase.headers) {
    for (const [k, v] of Object.entries(testCase.headers)) {
      interpolatedHeaders[k] = interpolateString(v, context);
    }
  }

  const interpolatedBody = testCase.body !== undefined
    ? interpolatePayload(testCase.body, context)
    : undefined;

  let transportRes: TransportResponse;
  try {
    transportRes = await executeSecureRequest({
      method: testCase.method,
      url: targetUrl,
      headers: interpolatedHeaders,
      body: interpolatedBody as string | object | undefined,
      timeoutMs: testCase.timeoutMs,
    });
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : "Unknown request error";
    return {
      result: {
        id: testCase.id,
        name: testCase.name,
        method: testCase.method,
        url: targetUrl,
        status: "ERROR",
        httpStatus: null,
        expectedStatus: testCase.expectedStatus,
        durationMs: 0,
        assertions: [],
        error: errMsg,
        timestamp,
      },
      updatedContext: nextContext,
    };
  }

  // Interpolate assertion rules (e.g. expected: "{{id}}")
  const interpolatedAssertions = testCase.assertions.map((rule) => ({
    ...rule,
    expected: rule.expected !== undefined ? interpolatePayload(rule.expected, context) : undefined,
  }));

  // Evaluate assertions
  const evalResult = evaluateAssertions(
    testCase.expectedStatus,
    interpolatedAssertions,
    transportRes
  );

  // Extract context variables generically (supporting custom mappings + auto-detected IDs)
  const finalContext = extractContextVariables(
    transportRes.jsonBody,
    testCase.extractVariables,
    nextContext
  );

  return {
    result: {
      id: testCase.id,
      name: testCase.name,
      method: testCase.method,
      url: targetUrl,
      status: evalResult.status,
      httpStatus: transportRes.statusCode,
      expectedStatus: testCase.expectedStatus,
      durationMs: transportRes.durationMs,
      assertions: evalResult.assertions,
      responsePreview: transportRes.preview,
      timestamp,
    },
    updatedContext: finalContext,
  };
}

/**
 * Runs a full test suite sequentially against the target base URL.
 */
export async function runTestSuite(suite: TestSuiteRequest): Promise<TestSuiteResponse> {
  const startTime = new Date().toISOString();
  const results: TestResult[] = [];
  let context: Record<string, string> = {};

  const suiteStart = performance.now();

  for (const testCase of suite.tests) {
    const { result, updatedContext } = await runSingleTest(testCase, suite.baseUrl, context);
    results.push(result);
    context = updatedContext;

    if (suite.stopOnFirstFailure && (result.status === "FAIL" || result.status === "ERROR")) {
      break;
    }
  }

  const suiteEnd = performance.now();
  const totalDurationMs = Math.round(suiteEnd - suiteStart);
  const endTime = new Date().toISOString();

  let passed = 0;
  let failed = 0;
  let errors = 0;
  let skipped = 0;

  for (const r of results) {
    if (r.status === "PASS") passed++;
    else if (r.status === "FAIL") failed++;
    else if (r.status === "ERROR") errors++;
    else if (r.status === "SKIPPED") skipped++;
  }

  const summary: TestSuiteSummary = {
    total: results.length,
    passed,
    failed,
    errors,
    skipped,
    durationMs: totalDurationMs,
    startTime,
    endTime,
  };

  return {
    success: errors === 0 && failed === 0,
    summary,
    results,
  };
}
