/**
 * API Forge — Assertion Engine
 *
 * Evaluates test criteria against HTTP responses:
 * - HTTP status code equality
 * - Response time thresholds
 * - Deep dot-notation JSON path navigation (e.g. "user.profile.id", "items.0.name", "length")
 * - Operator evaluations: equals, notEquals, contains, notContains, exists, notExists, greaterThan, lessThan, type
 */

import type { AssertionRule, AssertionResult, TestStatus } from "./types";
import type { TransportResponse } from "./transport";

/**
 * Extracts a value from an object using dot/bracket path notation.
 * Examples:
 *   "title" -> obj.title
 *   "items.0.id" -> obj.items[0].id
 *   "data.users.length" -> obj.data.users.length
 */
export function getByPath(obj: unknown, path?: string): unknown {
  if (!path || path.trim() === "" || path === "$") {
    return obj;
  }

  if (obj === null || obj === undefined) {
    return undefined;
  }

  const normalized = path
    .replace(/\[(\w+)\]/g, ".$1")
    .replace(/^\./, "");

  const parts = normalized.split(".");
  let current: unknown = obj;

  for (const part of parts) {
    if (current === null || current === undefined) {
      return undefined;
    }

    if (Array.isArray(current) && part === "length") {
      return current.length;
    }

    if (typeof current === "object" && current !== null) {
      current = (current as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }

  return current;
}

/**
 * Deep equality helper.
 */
function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return false;

  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepEqual(a[i], b[i])) return false;
    }
    return true;
  }

  if (Array.isArray(a) !== Array.isArray(b)) return false;

  const keysA = Object.keys(a as object);
  const keysB = Object.keys(b as object);
  if (keysA.length !== keysB.length) return false;

  for (const key of keysA) {
    if (!keysB.includes(key)) return false;
    if (!deepEqual((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key])) {
      return false;
    }
  }

  return true;
}

/**
 * Evaluates a single assertion rule against the transport response.
 */
export function evaluateRule(rule: AssertionRule, response: TransportResponse): AssertionResult {
  let targetValue: unknown;

  switch (rule.type) {
    case "status":
      targetValue = response.statusCode;
      break;

    case "responseTime":
      targetValue = response.durationMs;
      break;

    case "header":
      targetValue = rule.field ? response.headers[rule.field.toLowerCase()] : response.headers;
      break;

    case "jsonBody":
      targetValue = response.jsonBody;
      break;

    case "jsonField":
    default:
      targetValue = getByPath(response.jsonBody, rule.field);
      break;
  }

  let passed = false;
  let message = "";

  const fieldLabel = rule.field ? `Field "${rule.field}"` : rule.type;

  switch (rule.operator) {
    case "equals": {
      passed = deepEqual(targetValue, rule.expected);
      message = passed
        ? `${fieldLabel} equals ${JSON.stringify(rule.expected)}`
        : `Expected ${fieldLabel} to equal ${JSON.stringify(rule.expected)}, but got ${JSON.stringify(targetValue)}`;
      break;
    }

    case "notEquals": {
      passed = !deepEqual(targetValue, rule.expected);
      message = passed
        ? `${fieldLabel} does not equal ${JSON.stringify(rule.expected)}`
        : `Expected ${fieldLabel} not to equal ${JSON.stringify(rule.expected)}, but got ${JSON.stringify(targetValue)}`;
      break;
    }

    case "exists": {
      passed = targetValue !== undefined && targetValue !== null;
      message = passed
        ? `${fieldLabel} exists`
        : `Expected ${fieldLabel} to exist, but it was undefined or null`;
      break;
    }

    case "notExists": {
      passed = targetValue === undefined || targetValue === null;
      message = passed
        ? `${fieldLabel} does not exist`
        : `Expected ${fieldLabel} to not exist, but got ${JSON.stringify(targetValue)}`;
      break;
    }

    case "contains": {
      if (typeof targetValue === "string" && typeof rule.expected === "string") {
        passed = targetValue.includes(rule.expected);
      } else if (Array.isArray(targetValue)) {
        passed = targetValue.some((item) => deepEqual(item, rule.expected));
      } else if (typeof targetValue === "object" && targetValue !== null && typeof rule.expected === "string") {
        passed = rule.expected in targetValue;
      } else {
        passed = false;
      }
      message = passed
        ? `${fieldLabel} contains ${JSON.stringify(rule.expected)}`
        : `Expected ${fieldLabel} to contain ${JSON.stringify(rule.expected)}, but got ${JSON.stringify(targetValue)}`;
      break;
    }

    case "notContains": {
      if (typeof targetValue === "string" && typeof rule.expected === "string") {
        passed = !targetValue.includes(rule.expected);
      } else if (Array.isArray(targetValue)) {
        passed = !targetValue.some((item) => deepEqual(item, rule.expected));
      } else if (typeof targetValue === "object" && targetValue !== null && typeof rule.expected === "string") {
        passed = !(rule.expected in targetValue);
      } else {
        passed = true;
      }
      message = passed
        ? `${fieldLabel} does not contain ${JSON.stringify(rule.expected)}`
        : `Expected ${fieldLabel} not to contain ${JSON.stringify(rule.expected)}, but it did`;
      break;
    }

    case "greaterThan": {
      const numTarget = Number(targetValue);
      const numExpected = Number(rule.expected);
      passed = !Number.isNaN(numTarget) && !Number.isNaN(numExpected) && numTarget > numExpected;
      message = passed
        ? `${fieldLabel} (${numTarget}) is greater than ${numExpected}`
        : `Expected ${fieldLabel} to be > ${numExpected}, but got ${targetValue}`;
      break;
    }

    case "lessThan": {
      const numTarget = Number(targetValue);
      const numExpected = Number(rule.expected);
      passed = !Number.isNaN(numTarget) && !Number.isNaN(numExpected) && numTarget < numExpected;
      message = passed
        ? `${fieldLabel} (${numTarget}) is less than ${numExpected}`
        : `Expected ${fieldLabel} to be < ${numExpected}, but got ${targetValue}`;
      break;
    }

    case "type": {
      const expectedType = String(rule.expected).toLowerCase();
      if (expectedType === "array") {
        passed = Array.isArray(targetValue);
      } else if (expectedType === "null") {
        passed = targetValue === null;
      } else {
        passed = typeof targetValue === expectedType && targetValue !== null;
      }
      message = passed
        ? `${fieldLabel} is of type "${expectedType}"`
        : `Expected ${fieldLabel} to have type "${expectedType}", but got "${Array.isArray(targetValue) ? "array" : typeof targetValue}"`;
      break;
    }
  }

  return {
    rule,
    passed,
    actual: targetValue,
    message,
  };
}

/**
 * Evaluates all assertions (including the primary HTTP status check).
 * Returns the overall PASS / FAIL status and assertion breakdown.
 */
export function evaluateAssertions(
  expectedStatus: number,
  rules: AssertionRule[],
  response: TransportResponse
): { status: TestStatus; assertions: AssertionResult[] } {
  const results: AssertionResult[] = [];

  // Primary status code assertion
  const statusPassed = response.statusCode === expectedStatus;
  results.push({
    rule: {
      type: "status",
      operator: "equals",
      expected: expectedStatus,
      description: `HTTP Status Code should be ${expectedStatus}`,
    },
    passed: statusPassed,
    actual: response.statusCode,
    message: statusPassed
      ? `HTTP Status Code matches expected ${expectedStatus}`
      : `Expected HTTP Status ${expectedStatus}, but received ${response.statusCode}`,
  });

  // Evaluate user-configured rules
  for (const rule of rules) {
    const res = evaluateRule(rule, response);
    results.push(res);
  }

  const allPassed = results.every((r) => r.passed);
  return {
    status: allPassed ? "PASS" : "FAIL",
    assertions: results,
  };
}
