/**
 * API Forge — Test Engine Core Types and Validation Schemas
 */

import { z } from "zod";

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export const HttpMethodSchema = z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]);

export type AssertionOperator =
  | "equals"
  | "notEquals"
  | "contains"
  | "notContains"
  | "exists"
  | "notExists"
  | "greaterThan"
  | "lessThan"
  | "type";

export const AssertionOperatorSchema = z.enum([
  "equals",
  "notEquals",
  "contains",
  "notContains",
  "exists",
  "notExists",
  "greaterThan",
  "lessThan",
  "type",
]);

export const AssertionRuleSchema = z.object({
  id: z.string().optional(),
  type: z.enum(["status", "responseTime", "jsonField", "jsonBody", "header"]).default("jsonField"),
  field: z.string().optional().describe("Field path using dot notation e.g. 'title' or 'items.0.id'"),
  operator: AssertionOperatorSchema,
  expected: z.unknown().optional(),
  description: z.string().optional(),
});

export type AssertionRule = z.infer<typeof AssertionRuleSchema>;

export const TestCaseSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  description: z.string().optional(),
  method: HttpMethodSchema,
  endpoint: z.string().min(1).describe("Relative path or full URL"),
  headers: z.record(z.string(), z.string()).optional(),
  body: z.union([z.string(), z.record(z.string(), z.unknown()), z.array(z.unknown())]).optional(),
  expectedStatus: z.number().int().min(100).max(599).default(200),
  assertions: z.array(AssertionRuleSchema).default([]),
  timeoutMs: z.number().int().min(100).max(15000).default(5000),
  isDestructive: z.boolean().default(false),
  confirmedDestructive: z.boolean().optional(),
  extractVariables: z.record(z.string(), z.string()).optional().describe("Mapping of context variable names to JSONPath in response e.g. { orderId: 'data.id' }"),
});

export type TestCase = z.infer<typeof TestCaseSchema>;

export const TestSuiteRequestSchema = z.object({
  baseUrl: z.string().trim().min(1),
  tests: z.array(TestCaseSchema).min(1).max(50),
  stopOnFirstFailure: z.boolean().default(false),
});

export type TestSuiteRequest = z.infer<typeof TestSuiteRequestSchema>;

export type TestStatus = "PASS" | "FAIL" | "ERROR" | "SKIPPED";

export interface AssertionResult {
  rule: AssertionRule;
  passed: boolean;
  actual?: unknown;
  message: string;
}

export interface SanitizedResponsePreview {
  headers: Record<string, string>;
  bodySnippet: string;
  sizeBytes: number;
  contentType?: string;
  isJson: boolean;
}

export interface TestResult {
  id: string;
  name: string;
  method: HttpMethod;
  url: string;
  status: TestStatus;
  httpStatus: number | null;
  expectedStatus: number;
  durationMs: number;
  assertions: AssertionResult[];
  error?: string;
  responsePreview?: SanitizedResponsePreview;
  timestamp: string;
}

export interface TestSuiteSummary {
  total: number;
  passed: number;
  failed: number;
  errors: number;
  skipped: number;
  durationMs: number;
  startTime: string;
  endTime: string;
}

export interface TestSuiteResponse {
  success: boolean;
  summary: TestSuiteSummary;
  results: TestResult[];
  error?: string;
}
