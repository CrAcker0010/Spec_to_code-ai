/**
 * API Forge — OpenAPI Contract Test Runner
 *
 * Orchestrates contract test executions:
 * - Pre-validates request fixtures against OpenAPI schemas
 * - Reuses Phase 3A hardened HTTP transport with SSRF protection & IP pinning
 * - Validates response schemas against OpenAPI 3.0 / 3.1 contracts
 * - Tracks execution context across operations (e.g. captures assigned ID from POST)
 * - Enforces destructive operation confirmation gates
 */

import { executeSecureRequest } from "../tester/transport";
import { buildTestUrl, extractContextVariables } from "../tester/runner";
import type { HttpMethod, SanitizedResponsePreview } from "../tester/types";
import type {
  DiscoveredOperation,
  ContractTestResult,
  ContractTestSuiteResponse,
  ContractTestSuiteSummary,
  ContractTestExecutionRequest,
} from "./types";
import { parseOpenApiDocument } from "./parser";
import { discoverOperations } from "./discovery";
import { validateRequestContract, validateResponseContract } from "./validator";

/**
 * Executes a single contract test for a discovered operation.
 */
export async function runSingleContractTest(
  operation: DiscoveredOperation,
  baseUrl: string,
  fixtureData: {
    pathParams?: Record<string, string | number>;
    queryParams?: Record<string, string | number | boolean>;
    headers?: Record<string, string>;
    body?: unknown;
    confirmedDestructive?: boolean;
  } = {},
  context: Record<string, string> = {},
  openapiVersion = "3.1.0",
  timeoutMs = 5000
): Promise<{ result: ContractTestResult; updatedContext: Record<string, string> }> {
  const timestamp = new Date().toISOString();
  const nextContext = { ...context };

  // 1. Destructive Operation Confirmation Gate
  if (operation.isDestructive && !fixtureData.confirmedDestructive) {
    return {
      result: {
        id: `contract-${operation.operationId}`,
        operationId: operation.operationId,
        method: operation.method,
        path: operation.path,
        url: buildTestUrl(baseUrl, operation.path),
        status: "SKIPPED",
        httpStatus: null,
        expectedStatuses: Object.keys(operation.responses),
        durationMs: 0,
        mismatches: [],
        reason: "Destructive operation (DELETE) requires explicit confirmation before execution.",
        timestamp,
      },
      updatedContext: nextContext,
    };
  }

  // 2. Resolve Path Parameters
  let resolvedPath = operation.path;
  const pathParams = { ...(fixtureData.pathParams || {}) };

  // Auto-fill path parameters from execution context if available (e.g. id from previous POST)
  for (const p of operation.parameters) {
    if (p.in === "path" && pathParams[p.name] === undefined && nextContext[p.name]) {
      pathParams[p.name] = nextContext[p.name];
    }
  }

  // Replace {param} placeholders in path
  const missingPathParams: string[] = [];
  resolvedPath = resolvedPath.replace(/\{([a-zA-Z0-9_-]+)\}/g, (_, paramName) => {
    if (pathParams[paramName] !== undefined && pathParams[paramName] !== null) {
      return encodeURIComponent(String(pathParams[paramName]));
    }
    missingPathParams.push(paramName);
    return `{${paramName}}`;
  });

  if (missingPathParams.length > 0) {
    return {
      result: {
        id: `contract-${operation.operationId}`,
        operationId: operation.operationId,
        method: operation.method,
        path: operation.path,
        url: buildTestUrl(baseUrl, resolvedPath),
        status: "SKIPPED",
        httpStatus: null,
        expectedStatuses: Object.keys(operation.responses),
        durationMs: 0,
        mismatches: [],
        reason: `Missing required path parameter fixture: {${missingPathParams.join(", ")}}. Please provide an ID or run the creation step first.`,
        timestamp,
      },
      updatedContext: nextContext,
    };
  }

  // 3. Append Query Parameters if provided
  let finalUrl = buildTestUrl(baseUrl, resolvedPath);
  if (fixtureData.queryParams && Object.keys(fixtureData.queryParams).length > 0) {
    const urlObj = new URL(finalUrl);
    for (const [k, v] of Object.entries(fixtureData.queryParams)) {
      if (v !== undefined && v !== null) {
        urlObj.searchParams.append(k, String(v));
      }
    }
    finalUrl = urlObj.toString();
  }

  // 4. Resolve Request Body
  let requestBody = fixtureData.body;
  if (requestBody === undefined && operation.requestBody?.sampleBody) {
    requestBody = operation.requestBody.sampleBody;
  }

  // 5. Pre-validate Request Contract
  const requestValidation = validateRequestContract(
    operation,
    {
      pathParams,
      queryParams: fixtureData.queryParams,
      headers: fixtureData.headers,
      body: requestBody,
    },
    openapiVersion
  );

  // If request configuration error occurred, report configuration failure
  if (!requestValidation.valid && requestValidation.isConfigurationError) {
    return {
      result: {
        id: `contract-${operation.operationId}`,
        operationId: operation.operationId,
        method: operation.method,
        path: operation.path,
        url: finalUrl,
        status: "FAIL",
        httpStatus: null,
        expectedStatuses: Object.keys(operation.responses),
        durationMs: 0,
        mismatches: requestValidation.mismatches,
        reason: "Request contract pre-validation failed.",
        requestPreview: {
          method: operation.method,
          url: finalUrl,
          headers: fixtureData.headers || {},
          body: requestBody,
        },
        timestamp,
      },
      updatedContext: nextContext,
    };
  }

  // 6. Execute HTTP Request via Hardened Transport Layer
  const requestHeaders: Record<string, string> = {
    Accept: "application/json, */*",
    ...(fixtureData.headers || {}),
  };

  const startHr = performance.now();
  let transportRes;
  try {
    transportRes = await executeSecureRequest({
      method: operation.method,
      url: finalUrl,
      headers: requestHeaders,
      body: requestBody as string | object | undefined,
      timeoutMs,
    });
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : "Request failed";
    return {
      result: {
        id: `contract-${operation.operationId}`,
        operationId: operation.operationId,
        method: operation.method,
        path: operation.path,
        url: finalUrl,
        status: "ERROR",
        httpStatus: null,
        expectedStatuses: Object.keys(operation.responses),
        durationMs: Math.round(performance.now() - startHr),
        mismatches: [],
        error: errMsg,
        requestPreview: {
          method: operation.method,
          url: finalUrl,
          headers: requestHeaders,
          body: requestBody,
        },
        timestamp,
      },
      updatedContext: nextContext,
    };
  }

  // 7. Validate Response Contract
  const responseValidation = validateResponseContract(
    operation,
    transportRes,
    openapiVersion
  );

  // Combine any request schema warnings/mismatches with response mismatches
  const allMismatches = [...requestValidation.mismatches, ...responseValidation.mismatches];
  const passed = allMismatches.length === 0;

  // 8. Capture context variables generically from JSON response
  const finalContext = extractContextVariables(transportRes.jsonBody, undefined, nextContext);

  return {
    result: {
      id: `contract-${operation.operationId}`,
      operationId: operation.operationId,
      method: operation.method,
      path: operation.path,
      url: finalUrl,
      status: passed ? "PASS" : "FAIL",
      httpStatus: transportRes.statusCode,
      expectedStatuses: Object.keys(operation.responses),
      durationMs: transportRes.durationMs,
      mismatches: allMismatches,
      responsePreview: transportRes.preview,
      requestPreview: {
        method: operation.method,
        url: finalUrl,
        headers: requestHeaders,
        body: requestBody,
      },
      timestamp,
    },
    updatedContext: finalContext,
  };
}

/**
 * Runs contract tests across multiple operations in an OpenAPI document.
 */
export async function runContractTestSuite(
  request: ContractTestExecutionRequest
): Promise<ContractTestSuiteResponse> {
  const startTime = new Date().toISOString();
  const suiteStart = performance.now();

  const doc = parseOpenApiDocument(request.specContent);
  const discovery = discoverOperations(doc);

  const selectedOpIds = request.selectedOperations
    ? new Set(request.selectedOperations)
    : new Set(discovery.operations.map((o) => o.operationId));

  const operationsToTest = discovery.operations.filter((o) => selectedOpIds.has(o.operationId));

  const results: ContractTestResult[] = [];
  let context: Record<string, string> = {};

  for (const op of operationsToTest) {
    const fixtureData = request.fixtures?.[op.operationId] || {};
    const { result, updatedContext } = await runSingleContractTest(
      op,
      request.baseUrl,
      fixtureData,
      context,
      doc.openapiVersion,
      request.timeoutMs || 5000
    );

    results.push(result);
    context = updatedContext;
  }

  const durationMs = Math.round(performance.now() - suiteStart);
  const endTime = new Date().toISOString();

  let passed = 0;
  let failed = 0;
  let errors = 0;
  let skipped = 0;
  let notTested = 0;

  for (const r of results) {
    if (r.status === "PASS") passed++;
    else if (r.status === "FAIL") failed++;
    else if (r.status === "ERROR") errors++;
    else if (r.status === "SKIPPED") skipped++;
    else if (r.status === "NOT_TESTED") notTested++;
  }

  const summary: ContractTestSuiteSummary = {
    total: results.length,
    passed,
    failed,
    errors,
    skipped,
    notTested,
    durationMs,
    startTime,
    endTime,
  };

  return {
    success: failed === 0 && errors === 0,
    summary,
    results,
  };
}
