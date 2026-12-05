/**
 * API Forge — OpenAPI Contract Testing Core Types
 *
 * Defines structures for OpenAPI 3.0 / 3.1 documents,
 * discovered operations, validation rules, and contract test results.
 */

import { z } from "zod";
import type { HttpMethod, SanitizedResponsePreview } from "../tester/types";

export type ContractTestStatus = "PASS" | "FAIL" | "ERROR" | "SKIPPED" | "NOT_TESTED";

export interface DiscoveredParameter {
  name: string;
  in: "path" | "query" | "header" | "cookie";
  required: boolean;
  description?: string;
  schema?: Record<string, unknown>;
  example?: unknown;
}

export interface DiscoveredHeader {
  name: string;
  required: boolean;
  description?: string;
  schema?: Record<string, unknown>;
}

export interface DiscoveredResponse {
  statusCode: string;
  description: string;
  contentTypes: string[];
  schema?: Record<string, unknown>;
  headers?: Record<string, DiscoveredHeader>;
}

export interface DiscoveredRequestBody {
  required: boolean;
  contentTypes: string[];
  schema?: Record<string, unknown>;
  sampleBody?: unknown;
}

export interface DiscoveredOperation {
  operationId: string;
  method: HttpMethod;
  path: string;
  summary: string;
  description?: string;
  tags: string[];
  parameters: DiscoveredParameter[];
  requestBody?: DiscoveredRequestBody;
  responses: Record<string, DiscoveredResponse>;
  security?: Array<Record<string, string[]>>;
  isReadOnly: boolean;
  isDestructive: boolean;
  requiresStateChange: boolean;
  deprecated?: boolean;
  source?: "discovered" | "manual";
}

export interface ContractValidationMismatch {
  location: string; // e.g. "response.body.books[0].price", "response.status", "request.body.title"
  expected: unknown;
  actual: unknown;
  message: string;
  severity: "error" | "warning";
}

export interface ContractTestResult {
  id: string;
  operationId: string;
  method: HttpMethod;
  path: string;
  url: string;
  status: ContractTestStatus;
  httpStatus: number | null;
  expectedStatuses: string[];
  durationMs: number;
  mismatches: ContractValidationMismatch[];
  error?: string;
  reason?: string;
  responsePreview?: SanitizedResponsePreview;
  requestPreview?: {
    method: string;
    url: string;
    headers: Record<string, string>;
    body?: unknown;
  };
  timestamp: string;
}

export interface OpenApiSpecSummary {
  title: string;
  version: string;
  openapiVersion: string;
  description?: string;
  totalPaths: number;
  totalOperations: number;
  operations: DiscoveredOperation[];
  servers?: { url: string; description?: string }[];
  securitySchemes?: Record<string, unknown>;
  globalSecurity?: Array<Record<string, string[]>>;
}

export interface ParseSpecRequest {
  specContent: string;
  format?: "json" | "yaml" | "auto";
}

export interface ParseSpecResponse {
  success: boolean;
  summary?: OpenApiSpecSummary;
  error?: string;
}

export interface ContractTestExecutionRequest {
  baseUrl: string;
  specContent: string;
  selectedOperations?: string[]; // operationIds to test
  fixtures?: Record<
    string,
    {
      pathParams?: Record<string, string | number>;
      queryParams?: Record<string, string | number | boolean>;
      headers?: Record<string, string>;
      body?: unknown;
      confirmedDestructive?: boolean;
    }
  >;
  timeoutMs?: number;
}

export interface ContractTestSuiteSummary {
  total: number;
  passed: number;
  failed: number;
  errors: number;
  skipped: number;
  notTested: number;
  durationMs: number;
  startTime: string;
  endTime: string;
}

export interface ContractTestSuiteResponse {
  success: boolean;
  summary: ContractTestSuiteSummary;
  results: ContractTestResult[];
  error?: string;
}
