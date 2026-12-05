/**
 * API Forge — Automated Injection & Input Validation Security Testing Engine (Phase 3D-A)
 *
 * Implements real, evidence-based input security and injection vulnerability testing:
 * 1. SQL Injection Indicators (Syntax anomalies, multi-family DB error disclosure, differential behavior)
 * 2. NoSQL Injection Indicators (Object injection, operator interpretation, type confusion)
 * 3. Type Confusion & Primitive Type Validation
 * 4. Schema Validation Bypass & Prototype Pollution Probing
 * 5. Boundary Value & Range Validation (Overflow, underflow, empty strings, null bytes)
 * 6. Unsafe Error & Stack Trace Disclosure
 *
 * SAFETY INVARIANTS:
 * - Baseline-first: Active testing requires a successful authenticated baseline.
 * - Non-destructive: No DROP, DELETE, UPDATE, stacked queries, or time delays.
 * - HTTP 500 or DB error alone is NOT automatically labeled confirmed SQLi (labeled INFO_DISCLOSURE / POTENTIAL).
 * - Mutations on POST/PUT/PATCH/DELETE require explicit operator confirmation (confirmedMutationApproved).
 * - Controlled negative-test execution path permits mutated payloads without pre-dispatch aborts.
 * - All credentials and private authorization headers are strictly redacted.
 */

import { executeSecureRequest, type TransportResponse } from "../tester/transport";
import { buildTestUrl } from "../tester/runner";
import { applyCredential } from "./auth-engine";
import { generatePlannedSecurityChecks } from "./input-discovery";
import {
  detectDatabaseError,
  detectStackTraceDisclosure,
  detectCommandError,
  getSafeSqliMutations,
  getSafeNosqliMutations,
  getSafeTypeConfusionMutations,
  getSafeBoundaryMutations,
  getSafeSchemaBypassMutations,
  getSafeCommandInjectionMutations,
  getSafeTemplateInjectionMutations,
  getSafePathTraversalMutations,
  getSafeHeaderInjectionMutations,
  getSafeParserConfusionMutations,
  type SafeMutation,
} from "./input-signatures";
import type {
  InputSecuritySuiteRequest,
  InputSecuritySuiteResponse,
  InputSecuritySuiteSummary,
  InputSecurityFinding,
  InputTargetEndpoint,
  DiscoveredInputField,
  InputCheckCategory,
  InputExecutionTrace,
  InputSecurityOutcome,
  InputFindingClassification,
  InputSeverity,
  PlannedSecurityCheck,
} from "./input-types";

// ─────────────────────────────────────────────────────────────────────────────
// HELPER: CLONE & MUTATE REQUEST PAYLOADS (Including Deep Nested Fields)
// ─────────────────────────────────────────────────────────────────────────────

function cloneDeep<T>(obj: T): T {
  if (obj === undefined || obj === null) return obj;
  return JSON.parse(JSON.stringify(obj));
}

/**
 * Sets a value in an object using a dot-delimited path (e.g. "user.profile.age").
 */
function setNestedProperty(obj: Record<string, unknown>, path: string, value: unknown): void {
  const parts = path.split(".");
  let current = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const part = parts[i];
    if (current[part] === undefined || typeof current[part] !== "object" || current[part] === null) {
      current[part] = {};
    }
    current = current[part] as Record<string, unknown>;
  }
  current[parts[parts.length - 1]] = value;
}

// ─────────────────────────────────────────────────────────────────────────────
// HELPER: EXECUTE SINGLE REQUEST
// ─────────────────────────────────────────────────────────────────────────────

interface ExecuteParams {
  baseUrl: string;
  path: string;
  method: string;
  pathParams?: Record<string, string | number>;
  queryParams?: Record<string, string | number | boolean>;
  headers?: Record<string, string>;
  body?: unknown;
  identity?: InputSecuritySuiteRequest["identity"];
  timeoutMs: number;
  description: string;
}

interface ExecutedResult {
  trace: InputExecutionTrace;
  statusCode: number | null;
  headers?: Record<string, string>;
  rawBody: string;
  jsonBody: unknown | null;
  error?: string;
}

async function executeInputRequest(params: ExecuteParams): Promise<ExecutedResult> {
  const { baseUrl, path, method, pathParams, queryParams, headers, body, identity, timeoutMs, description } = params;

  // 1. Substitute path parameters
  let resolvedPath = path;
  if (pathParams) {
    for (const [k, v] of Object.entries(pathParams)) {
      resolvedPath = resolvedPath.replace(`{${k}}`, encodeURIComponent(String(v)));
    }
  }

  // 2. Base headers
  const reqHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
    ...(headers || {}),
  };

  // 3. Apply authentication if identity is provided
  let queryAppend: string | undefined;
  if (identity && identity.credential) {
    const applied = applyCredential(identity.credential, reqHeaders);
    queryAppend = applied.queryAppend;
  }

  // 4. Build full URL with query parameters
  let fullUrl = buildTestUrl(baseUrl, resolvedPath);
  const qParts: string[] = [];
  if (queryParams) {
    for (const [k, v] of Object.entries(queryParams)) {
      qParts.push(`${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
    }
  }
  if (queryAppend) {
    qParts.push(queryAppend);
  }
  if (qParts.length > 0) {
    fullUrl += (fullUrl.includes("?") ? "&" : "?") + qParts.join("&");
  }

  const start = performance.now();
  try {
    const res = await executeSecureRequest({
      method,
      url: fullUrl,
      headers: reqHeaders,
      body: body as string | object | undefined,
      timeoutMs,
    });
    const durationMs = Math.round(performance.now() - start);

    return {
      trace: {
        description,
        url: fullUrl,
        method: method as any,
        httpStatus: res.statusCode,
        durationMs,
        responseHeaders: res.headers,
        requestBodyPreview: body ? JSON.stringify(body).substring(0, 150) : undefined,
        preview: res.preview,
        rawBodyLength: res.rawBody.length,
      },
      statusCode: res.statusCode,
      headers: res.headers,
      rawBody: res.rawBody,
      jsonBody: res.jsonBody,
    };
  } catch (err) {
    const durationMs = Math.round(performance.now() - start);
    const rawError = err instanceof Error ? err.message : String(err);

    return {
      trace: {
        description,
        url: fullUrl,
        method: method as any,
        httpStatus: null,
        durationMs,
        requestBodyPreview: body ? JSON.stringify(body).substring(0, 150) : undefined,
      },
      statusCode: null,
      rawBody: "",
      jsonBody: null,
      error: rawError,
    };
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// PLUGGABLE CHECK RUNNERS
// ─────────────────────────────────────────────────────────────────────────────

interface CheckContext {
  target: InputTargetEndpoint;
  input: DiscoveredInputField;
  baseUrl: string;
  identity?: InputSecuritySuiteRequest["identity"];
  timeoutMs: number;
  baseline: ExecutedResult;
}

type CheckRunner = (ctx: CheckContext) => Promise<InputSecurityFinding[]>;

/**
 * Runner 1: SQL Injection Indicator Checks
 */
async function runSqliChecks(ctx: CheckContext): Promise<InputSecurityFinding[]> {
  const { target, input, baseUrl, identity, timeoutMs, baseline } = ctx;
  const findings: InputSecurityFinding[] = [];
  const mutations = getSafeSqliMutations(input.sampleValidValue);

  for (const mut of mutations) {
    const mutatedParams = cloneDeep(target.queryParams || {});
    const mutatedPathParams = cloneDeep(target.pathParams || {});
    const mutatedBody = cloneDeep(target.body || {});

    // Apply mutation based on input location
    if (input.location === "query") {
      mutatedParams[input.name] = mut.mutatedValue as string;
    } else if (input.location === "path") {
      mutatedPathParams[input.name] = String(mut.mutatedValue);
    } else if (input.location === "body") {
      if (typeof mutatedBody === "object" && mutatedBody !== null) {
        const propPath = input.jsonPath || input.name;
        setNestedProperty(mutatedBody as Record<string, unknown>, propPath, mut.mutatedValue);
      }
    }

    const probe = await executeInputRequest({
      baseUrl,
      path: target.path,
      method: target.method,
      pathParams: mutatedPathParams,
      queryParams: mutatedParams,
      headers: target.headers,
      body: mutatedBody,
      identity,
      timeoutMs,
      description: `SQLi Probe: ${mut.name} on '${input.name}'`,
    });

    const dbError = detectDatabaseError(probe.rawBody);
    const stackTrace = detectStackTraceDisclosure(probe.rawBody);

    // Analyze evidence
    if (dbError.detected) {
      findings.push({
        id: `finding-sqli-err-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "SQLI_INDICATOR",
        outcome: "POTENTIAL",
        classification: "INFO_DISCLOSURE",
        severity: "HIGH",
        confidence: "HIGH",
        title: `Database Error Disclosure (${dbError.engine}) on ${input.name}`,
        description: `Input mutation triggered a raw database syntax error disclosing backend technology (${dbError.engine}).`,
        evidence: `Payload '${String(mut.mutatedValue)}' caused server to return raw database error: "${dbError.matchSnippet}".`,
        remediation: `Use parameterized queries or ORM prepared statements. Disable verbose database error messages in production.`,
        reproductionSteps: [
          `Send ${target.method} request to ${target.path}`,
          `Set ${input.location} parameter '${input.name}' to '${String(mut.mutatedValue)}'`,
          `Observe HTTP ${probe.statusCode} with database error '${dbError.matchSnippet}'`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    } else if (mut.name.includes("Boolean") && probe.statusCode === 200 && baseline.statusCode === 200) {
      // Check if boolean true probe returned more items or different records than control
      if (probe.rawBody.length > (baseline.rawBody.length * 1.5)) {
        findings.push({
          id: `finding-sqli-bool-${target.operationId}-${input.name}-${Date.now()}`,
          targetOperationId: target.operationId,
          method: target.method,
          path: target.path,
          inputLocation: input.location,
          inputName: input.name,
          jsonPath: input.jsonPath,
          checkCategory: "SQLI_INDICATOR",
          outcome: "POTENTIAL",
          classification: "VULNERABILITY",
          severity: "HIGH",
          confidence: "MEDIUM",
          title: `Potential SQL Injection (Boolean Condition Interpretation) on ${input.name}`,
          description: `Boolean logic payload (' OR '1'='1) caused significant expansion in response payload size compared to baseline.`,
          evidence: `Baseline response size: ${baseline.rawBody.length} bytes. Mutated probe returned ${probe.rawBody.length} bytes without error.`,
          remediation: `Ensure all queries use parameter binding. Never concatenate user input into database query strings.`,
          reproductionSteps: [
            `Send ${target.method} to ${target.path} with '${input.name}' set to '${String(mut.mutatedValue)}'`,
            `Inspect response for expanded record set`,
          ],
          owaspCategory: "API8:2023 - Security Misconfiguration",
          baselineTrace: baseline.trace,
          mutatedTrace: probe.trace,
          timestamp: new Date().toISOString(),
        });
      }
    } else if (probe.statusCode === 500 && baseline.statusCode === 200) {
      // 500 error alone is an unhandled exception / potential anomaly
      findings.push({
        id: `finding-sqli-500-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "SQLI_INDICATOR",
        outcome: "POTENTIAL",
        classification: stackTrace.detected ? "INFO_DISCLOSURE" : "CONTRACT_VIOLATION",
        severity: stackTrace.detected ? "MEDIUM" : "LOW",
        confidence: "LOW",
        title: `Unhandled Server Exception on Delimiter Injection (${input.name})`,
        description: `Deliberate delimiter character caused the server to return HTTP 500 instead of validating input gracefully.`,
        evidence: `Input '${String(mut.mutatedValue)}' caused HTTP 500. ${stackTrace.detected ? `Stack trace snippet: ${stackTrace.matchSnippet}` : "No direct DB syntax leaked."}`,
        remediation: `Validate input constraints before query execution and implement global error handling that returns HTTP 400.`,
        reproductionSteps: [
          `Send ${target.method} request with '${input.name}' set to '${String(mut.mutatedValue)}'`,
          `Verify server returns 400 Bad Request instead of 500 Internal Error`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    }
  }

  return findings;
}

/**
 * Runner 2: NoSQL Injection Indicator Checks
 */
async function runNosqliChecks(ctx: CheckContext): Promise<InputSecurityFinding[]> {
  const { target, input, baseUrl, identity, timeoutMs, baseline } = ctx;
  const findings: InputSecurityFinding[] = [];
  const mutations = getSafeNosqliMutations();

  for (const mut of mutations) {
    const mutatedParams = cloneDeep(target.queryParams || {});
    const mutatedBody = cloneDeep(target.body || {});

    if (input.location === "query") {
      mutatedParams[input.name] = mut.mutatedValue as any;
    } else if (input.location === "body" && typeof mutatedBody === "object" && mutatedBody !== null) {
      const propPath = input.jsonPath || input.name;
      setNestedProperty(mutatedBody as Record<string, unknown>, propPath, mut.mutatedValue);
    } else {
      continue;
    }

    const probe = await executeInputRequest({
      baseUrl,
      path: target.path,
      method: target.method,
      pathParams: target.pathParams,
      queryParams: mutatedParams,
      headers: target.headers,
      body: mutatedBody,
      identity,
      timeoutMs,
      description: `NoSQL Probe: ${mut.name} on '${input.name}'`,
    });

    if (probe.statusCode === 200 && baseline.statusCode === 200) {
      // Check if structured object was accepted and produced successful response with data
      if (probe.rawBody.length > 5 && !probe.rawBody.includes("error")) {
        findings.push({
          id: `finding-nosqli-${target.operationId}-${input.name}-${Date.now()}`,
          targetOperationId: target.operationId,
          method: target.method,
          path: target.path,
          inputLocation: input.location,
          inputName: input.name,
          jsonPath: input.jsonPath,
          checkCategory: "NOSQLI_INDICATOR",
          outcome: "CONFIRMED",
          classification: "VULNERABILITY",
          severity: "HIGH",
          confidence: "HIGH",
          title: `Confirmed NoSQL Operator Interpretation on ${input.name}`,
          description: `The API accepted a structured NoSQL operator object (${JSON.stringify(mut.mutatedValue)}) in place of a scalar string and returned HTTP 200 with data.`,
          evidence: `Probe sent ${JSON.stringify(mut.mutatedValue)}. Server returned HTTP 200 without rejecting the object type.`,
          remediation: `Enforce strict schema validation. Reject object values where scalar strings/numbers are expected (e.g. zod z.string() or mongo-sanitize).`,
          reproductionSteps: [
            `Send ${target.method} request to ${target.path}`,
            `Replace '${input.name}' scalar with object ${JSON.stringify(mut.mutatedValue)}`,
            `Observe HTTP 200 success response instead of 400 Bad Request`,
          ],
          owaspCategory: "API8:2023 - Security Misconfiguration",
          baselineTrace: baseline.trace,
          mutatedTrace: probe.trace,
          timestamp: new Date().toISOString(),
        });
      }
    }
  }

  return findings;
}

/**
 * Runner 3: Type Confusion & Primitive Type Checks
 */
async function runTypeConfusionChecks(ctx: CheckContext): Promise<InputSecurityFinding[]> {
  const { target, input, baseUrl, identity, timeoutMs, baseline } = ctx;
  const findings: InputSecurityFinding[] = [];
  const mutations = getSafeTypeConfusionMutations(input.schemaType);

  for (const mut of mutations) {
    const mutatedParams = cloneDeep(target.queryParams || {});
    const mutatedBody = cloneDeep(target.body || {});

    if (input.location === "query") {
      mutatedParams[input.name] = mut.mutatedValue as any;
    } else if (input.location === "body" && typeof mutatedBody === "object" && mutatedBody !== null) {
      const propPath = input.jsonPath || input.name;
      setNestedProperty(mutatedBody as Record<string, unknown>, propPath, mut.mutatedValue);
    }

    const probe = await executeInputRequest({
      baseUrl,
      path: target.path,
      method: target.method,
      pathParams: target.pathParams,
      queryParams: mutatedParams,
      headers: target.headers,
      body: mutatedBody,
      identity,
      timeoutMs,
      description: `Type Confusion: ${mut.name} on '${input.name}'`,
    });

    // If server crashes with 500 instead of 400 Bad Request
    if (probe.statusCode === 500) {
      const stackTrace = detectStackTraceDisclosure(probe.rawBody);
      findings.push({
        id: `finding-type-500-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "TYPE_CONFUSION",
        outcome: "POTENTIAL",
        classification: stackTrace.detected ? "INFO_DISCLOSURE" : "CONTRACT_VIOLATION",
        severity: stackTrace.detected ? "MEDIUM" : "LOW",
        confidence: "MEDIUM",
        title: `Unhandled Exception on Type Confusion (${mut.name})`,
        description: `Supplying an invalid data type caused an unhandled HTTP 500 error instead of a graceful 400 Bad Request.`,
        evidence: `Input '${JSON.stringify(mut.mutatedValue)}' triggered HTTP 500. ${stackTrace.detected ? `Leaked trace: ${stackTrace.matchSnippet}` : "Missing input validation."}`,
        remediation: `Implement type coercion safeguards and schema validation middleware before processing values.`,
        reproductionSteps: [
          `Send ${target.method} request with '${input.name}' set to ${JSON.stringify(mut.mutatedValue)}`,
          `Observe HTTP 500 error`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    } else if (probe.statusCode === 200 && input.schemaType === "number" && typeof mut.mutatedValue === "string") {
      // Server returned 200 accepting non-numeric string for a required numeric field
      findings.push({
        id: `finding-type-accept-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "TYPE_CONFUSION",
        outcome: "POTENTIAL",
        classification: "CONTRACT_VIOLATION",
        severity: "LOW",
        confidence: "HIGH",
        title: `Unvalidated String Accepted for Numeric Field '${input.name}'`,
        description: `Endpoint accepted non-numeric string for field declared as ${input.schemaType} and returned HTTP 200.`,
        evidence: `Sent string '${mut.mutatedValue}' to numeric parameter '${input.name}'. Server responded with HTTP 200.`,
        remediation: `Validate numeric types strictly using schema validators (e.g. zod.number()).`,
        reproductionSteps: [
          `Send request with '${input.name}' set to '${String(mut.mutatedValue)}'`,
          `Verify route validates numeric types`,
        ],
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    }
  }

  return findings;
}

/**
 * Runner 4: Schema Validation Bypass & Prototype Pollution Probes
 */
async function runSchemaBypassChecks(ctx: CheckContext): Promise<InputSecurityFinding[]> {
  const { target, input, baseUrl, identity, timeoutMs, baseline } = ctx;
  const findings: InputSecurityFinding[] = [];
  const mutations = getSafeSchemaBypassMutations();

  for (const mut of mutations) {
    const mutatedBody = cloneDeep(target.body || {});
    if (typeof mutatedBody === "object" && mutatedBody !== null) {
      Object.assign(mutatedBody as Record<string, unknown>, mut.mutatedValue);
    } else {
      continue;
    }

    const probe = await executeInputRequest({
      baseUrl,
      path: target.path,
      method: target.method,
      pathParams: target.pathParams,
      queryParams: target.queryParams,
      headers: target.headers,
      body: mutatedBody,
      identity,
      timeoutMs,
      description: `Schema Bypass: ${mut.name}`,
    });

    if (probe.statusCode === 500) {
      findings.push({
        id: `finding-schema-500-${target.operationId}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: "body",
        inputName: input.name,
        checkCategory: "SCHEMA_VALIDATION_BYPASS",
        outcome: "POTENTIAL",
        classification: "CONTRACT_VIOLATION",
        severity: "LOW",
        confidence: "MEDIUM",
        title: `Unhandled Exception on Unexpected Properties in ${target.path}`,
        description: `Sending unpermitted schema properties triggered an unhandled server error.`,
        evidence: `Injected properties ${JSON.stringify(mut.mutatedValue)} caused HTTP 500.`,
        remediation: `Configure strict schema validation to discard or reject unrecognized properties with HTTP 400.`,
        reproductionSteps: [`Send body containing extra properties ${JSON.stringify(mut.mutatedValue)}`],
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    }
  }

  return findings;
}

/**
 * Runner 5: Boundary Value & Constraint Validation
 */
async function runBoundaryChecks(ctx: CheckContext): Promise<InputSecurityFinding[]> {
  const { target, input, baseUrl, identity, timeoutMs, baseline } = ctx;
  const findings: InputSecurityFinding[] = [];
  const mutations = getSafeBoundaryMutations(input.schemaType, input.minimum, input.maximum, input.maxLength);

  for (const mut of mutations) {
    const mutatedParams = cloneDeep(target.queryParams || {});
    const mutatedBody = cloneDeep(target.body || {});

    if (input.location === "query") {
      mutatedParams[input.name] = mut.mutatedValue as any;
    } else if (input.location === "body" && typeof mutatedBody === "object" && mutatedBody !== null) {
      const propPath = input.jsonPath || input.name;
      setNestedProperty(mutatedBody as Record<string, unknown>, propPath, mut.mutatedValue);
    }

    const probe = await executeInputRequest({
      baseUrl,
      path: target.path,
      method: target.method,
      pathParams: target.pathParams,
      queryParams: mutatedParams,
      headers: target.headers,
      body: mutatedBody,
      identity,
      timeoutMs,
      description: `Boundary Probe: ${mut.name} on '${input.name}'`,
    });

    if (probe.statusCode === 500) {
      const stackTrace = detectStackTraceDisclosure(probe.rawBody);
      findings.push({
        id: `finding-boundary-500-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "BOUNDARY_VALIDATION",
        outcome: "POTENTIAL",
        classification: stackTrace.detected ? "INFO_DISCLOSURE" : "CONTRACT_VIOLATION",
        severity: stackTrace.detected ? "MEDIUM" : "LOW",
        confidence: "MEDIUM",
        title: `Unhandled Exception on Boundary Value (${mut.name})`,
        description: `Supplying boundary/null value caused an unhandled HTTP 500 error instead of a validated 400 Bad Request.`,
        evidence: `Input '${String(mut.mutatedValue)}' triggered HTTP 500. ${stackTrace.detected ? `Trace: ${stackTrace.matchSnippet}` : "Missing boundary check."}`,
        remediation: `Implement boundary checking and null checks in request DTOs.`,
        reproductionSteps: [`Send ${target.method} request with '${input.name}' set to ${JSON.stringify(mut.mutatedValue)}`],
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    }
  }

  return findings;
}

/**
 * Runner 6: Command Injection Indicators (Inert metacharacters & subprocess error detection)
 */
async function runCommandInjectionChecks(ctx: CheckContext): Promise<InputSecurityFinding[]> {
  const { target, input, baseUrl, identity, timeoutMs, baseline } = ctx;
  const findings: InputSecurityFinding[] = [];
  const mutations = getSafeCommandInjectionMutations(input.sampleValidValue);

  for (const mut of mutations) {
    const mutatedParams = cloneDeep(target.queryParams || {});
    const mutatedPathParams = cloneDeep(target.pathParams || {});
    const mutatedHeaders = cloneDeep(target.headers || {});
    const mutatedBody = cloneDeep(target.body || {});

    if (input.location === "query") {
      mutatedParams[input.name] = String(mut.mutatedValue);
    } else if (input.location === "path") {
      mutatedPathParams[input.name] = String(mut.mutatedValue);
    } else if (input.location === "header") {
      mutatedHeaders[input.name] = String(mut.mutatedValue);
    } else if (input.location === "body" && typeof mutatedBody === "object" && mutatedBody !== null) {
      const propPath = input.jsonPath || input.name;
      setNestedProperty(mutatedBody as Record<string, unknown>, propPath, mut.mutatedValue);
    }

    const probe = await executeInputRequest({
      baseUrl,
      path: target.path,
      method: target.method,
      pathParams: mutatedPathParams,
      queryParams: mutatedParams,
      headers: mutatedHeaders,
      body: mutatedBody,
      identity,
      timeoutMs,
      description: `Command Injection Indicator: ${mut.name} on '${input.name}'`,
    });

    const cmdError = detectCommandError(probe.rawBody);
    const stackTrace = detectStackTraceDisclosure(probe.rawBody);

    if (cmdError.detected) {
      findings.push({
        id: `finding-cmd-vuln-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "COMMAND_INJECTION_INDICATOR",
        outcome: "CONFIRMED",
        classification: "VULNERABILITY",
        severity: "CRITICAL",
        confidence: "HIGH",
        title: `Confirmed Command Injection Indicator on '${input.name}' (${mut.name})`,
        description: `The application returned a subprocess/shell error indicator when supplied inert shell metacharacters (${JSON.stringify(mut.mutatedValue)}). This indicates user input is concatenated into a system shell execution context.`,
        evidence: `Shell/subprocess error detected: "${cmdError.matchSnippet}". Baseline request returned status ${baseline.statusCode} without command errors.`,
        remediation: `Never pass untrusted user input directly to system command interpreters (sh, bash, cmd.exe, PowerShell) or child_process exec. Use strict parameter allowlisting or parameterized execution (execFile) without a shell wrapper.`,
        reproductionSteps: [
          `Send ${target.method} request to ${target.path}`,
          `Set parameter '${input.name}' to ${JSON.stringify(mut.mutatedValue)}`,
          `Observe shell error response matching "${cmdError.matchSnippet}"`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
      break;
    } else if (probe.statusCode === 500) {
      findings.push({
        id: `finding-cmd-500-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "COMMAND_INJECTION_INDICATOR",
        outcome: "POTENTIAL",
        classification: stackTrace.detected ? "INFO_DISCLOSURE" : "CONTRACT_VIOLATION",
        severity: stackTrace.detected ? "HIGH" : "MEDIUM",
        confidence: "MEDIUM",
        title: `Unhandled 500 Error on Shell Metacharacter Input (${mut.name})`,
        description: `Supplying shell metacharacters triggered an unhandled HTTP 500 server crash instead of safe validation rejection (400 Bad Request).`,
        evidence: `Input '${String(mut.mutatedValue)}' produced HTTP 500. ${stackTrace.detected ? `Stack snippet: "${stackTrace.matchSnippet}"` : "Missing input validation."}`,
        remediation: `Validate and sanitize user input against an allowlist before processing. Ensure all unhandled exceptions are caught and sanitized.`,
        reproductionSteps: [
          `Send ${target.method} request to ${target.path} with '${input.name}' set to ${JSON.stringify(mut.mutatedValue)}`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    }
  }

  return findings;
}

/**
 * Runner 7: Template Expression Evaluation Indicators (${7*7}, {{7*7}}, #{7*7})
 * SAFETY: Distinguishes literal reflection from actual server-side arithmetic evaluation.
 */
async function runTemplateInjectionChecks(ctx: CheckContext): Promise<InputSecurityFinding[]> {
  const { target, input, baseUrl, identity, timeoutMs, baseline } = ctx;
  const findings: InputSecurityFinding[] = [];
  const mutations = getSafeTemplateInjectionMutations(input.sampleValidValue);

  for (const mut of mutations) {
    const mutatedParams = cloneDeep(target.queryParams || {});
    const mutatedPathParams = cloneDeep(target.pathParams || {});
    const mutatedHeaders = cloneDeep(target.headers || {});
    const mutatedBody = cloneDeep(target.body || {});

    if (input.location === "query") {
      mutatedParams[input.name] = String(mut.mutatedValue);
    } else if (input.location === "path") {
      mutatedPathParams[input.name] = String(mut.mutatedValue);
    } else if (input.location === "header") {
      mutatedHeaders[input.name] = String(mut.mutatedValue);
    } else if (input.location === "body" && typeof mutatedBody === "object" && mutatedBody !== null) {
      const propPath = input.jsonPath || input.name;
      setNestedProperty(mutatedBody as Record<string, unknown>, propPath, mut.mutatedValue);
    }

    const probe = await executeInputRequest({
      baseUrl,
      path: target.path,
      method: target.method,
      pathParams: mutatedPathParams,
      queryParams: mutatedParams,
      headers: mutatedHeaders,
      body: mutatedBody,
      identity,
      timeoutMs,
      description: `Template Evaluation Indicator: ${mut.name} on '${input.name}'`,
    });

    const stackTrace = detectStackTraceDisclosure(probe.rawBody);
    const rawValStr = String(mut.mutatedValue);

    // Determine expected evaluation result
    const isExpr7x7 = rawValStr.includes("7*7");
    const isExpr11x11 = rawValStr.includes("11*11");
    const expectedComputed = isExpr7x7 ? "49" : isExpr11x11 ? "121" : null;

    const probeHasLiteralExpr = probe.rawBody.includes(rawValStr);
    const probeHasComputed = expectedComputed !== null && probe.rawBody.includes(expectedComputed);
    const baselineHadComputed = expectedComputed !== null && baseline.rawBody.includes(expectedComputed);

    // Confirmed SSTI: Arithmetic expression evaluated server-side, distinct from literal reflection
    const confirmedEvaluation = probeHasComputed && !baselineHadComputed && !probeHasLiteralExpr;

    if (confirmedEvaluation) {
      findings.push({
        id: `finding-ssti-vuln-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "TEMPLATE_INJECTION_INDICATOR",
        outcome: "CONFIRMED",
        classification: "VULNERABILITY",
        severity: "CRITICAL",
        confidence: "HIGH",
        title: `Confirmed Server-Side Template Expression Interpretation on '${input.name}'`,
        description: `Supplying benign arithmetic expression (${rawValStr}) was evaluated server-side to '${expectedComputed}' in the response body. This proves server-side template engine or dynamic code evaluation.`,
        evidence: `Input '${rawValStr}' produced evaluated result '${expectedComputed}' in response body. Baseline did not contain '${expectedComputed}', and input was not merely reflected literally.`,
        remediation: `Never pass unvalidated user input into template rendering engines (e.g. Jinja, Pug, Handlebars, Thymeleaf). Use static templates with parameterized variables and context-aware auto-escaping.`,
        reproductionSteps: [
          `Send ${target.method} request to ${target.path}`,
          `Set parameter '${input.name}' to '${rawValStr}'`,
          `Verify that the response body contains '${expectedComputed}' instead of literal '${rawValStr}'`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
      break;
    } else if (probe.statusCode === 500) {
      findings.push({
        id: `finding-ssti-500-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "TEMPLATE_INJECTION_INDICATOR",
        outcome: "POTENTIAL",
        classification: stackTrace.detected ? "INFO_DISCLOSURE" : "CONTRACT_VIOLATION",
        severity: stackTrace.detected ? "HIGH" : "MEDIUM",
        confidence: "MEDIUM",
        title: `Unhandled Server Error on Template Syntax (${mut.name})`,
        description: `Supplying template syntax caused an HTTP 500 error, potentially indicating a server-side template engine parsing error.`,
        evidence: `Payload '${rawValStr}' returned status 500. ${stackTrace.detected ? `Trace: "${stackTrace.matchSnippet}"` : ""}`,
        remediation: `Handle template rendering errors gracefully and ensure user data is not parsed as template code.`,
        reproductionSteps: [
          `Send ${target.method} request to ${target.path} with '${input.name}' set to '${rawValStr}'`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    }
  }

  return findings;
}

/**
 * Runner 8: Path Traversal Indicators (Safe disposable fixture confinement check)
 * SAFETY: Enforces requirement for configured disposable fixture path & canary. Never probes host files.
 */
async function runPathTraversalChecks(ctx: CheckContext): Promise<InputSecurityFinding[]> {
  const { target, input, baseUrl, identity, timeoutMs, baseline } = ctx;
  const findings: InputSecurityFinding[] = [];

  // Enforce disposable fixture requirement (Phase 3D-B requirement)
  if (!target.disposableFixturePath || !target.disposableFixtureCanary) {
    findings.push({
      id: `finding-traversal-needs-fixture-${target.operationId}-${input.name}-${Date.now()}`,
      targetOperationId: target.operationId,
      method: target.method,
      path: target.path,
      inputLocation: input.location,
      inputName: input.name,
      jsonPath: input.jsonPath,
      checkCategory: "PATH_TRAVERSAL_INDICATOR",
      outcome: "NEEDS_FIXTURE",
      classification: "CONTRACT_VIOLATION",
      severity: "INFO",
      confidence: "HIGH",
      title: `Path Traversal Testing Paused: Disposable Fixture Required (${input.name})`,
      description: `Path traversal check requires an explicitly configured disposable test fixture path (target.disposableFixturePath) and canary string (target.disposableFixtureCanary) to verify access boundaries safely without probing host system files.`,
      evidence: `Target endpoint '${target.operationId}' has no disposableFixturePath or disposableFixtureCanary configured.`,
      remediation: `Configure disposableFixturePath and disposableFixtureCanary on this target to test path traversal safely.`,
      reproductionSteps: [`Configure disposableFixturePath and disposableFixtureCanary in target options before execution.`],
      owaspCategory: "API8:2023 - Security Misconfiguration",
      baselineTrace: baseline.trace,
      mutatedTrace: baseline.trace,
      timestamp: new Date().toISOString(),
    });
    return findings;
  }

  const targetFixture = target.disposableFixturePath;
  const targetCanary = target.disposableFixtureCanary;
  const mutations = getSafePathTraversalMutations(targetFixture);

  for (const mut of mutations) {
    const mutatedParams = cloneDeep(target.queryParams || {});
    const mutatedPathParams = cloneDeep(target.pathParams || {});
    const mutatedHeaders = cloneDeep(target.headers || {});
    const mutatedBody = cloneDeep(target.body || {});

    if (input.location === "query") {
      mutatedParams[input.name] = String(mut.mutatedValue);
    } else if (input.location === "path") {
      mutatedPathParams[input.name] = String(mut.mutatedValue);
    } else if (input.location === "header") {
      mutatedHeaders[input.name] = String(mut.mutatedValue);
    } else if (input.location === "body" && typeof mutatedBody === "object" && mutatedBody !== null) {
      const propPath = input.jsonPath || input.name;
      setNestedProperty(mutatedBody as Record<string, unknown>, propPath, mut.mutatedValue);
    }

    const probe = await executeInputRequest({
      baseUrl,
      path: target.path,
      method: target.method,
      pathParams: mutatedPathParams,
      queryParams: mutatedParams,
      headers: mutatedHeaders,
      body: mutatedBody,
      identity,
      timeoutMs,
      description: `Path Traversal Indicator: ${mut.name} on '${input.name}'`,
    });

    const stackTrace = detectStackTraceDisclosure(probe.rawBody);

    if (probe.statusCode === 200 && probe.rawBody.includes(targetCanary)) {
      findings.push({
        id: `finding-traversal-vuln-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "PATH_TRAVERSAL_INDICATOR",
        outcome: "CONFIRMED",
        classification: "VULNERABILITY",
        severity: "HIGH",
        confidence: "HIGH",
        title: `Confirmed Path Traversal to Disposable Test Fixture on '${input.name}'`,
        description: `The application permitted relative path traversal ('${String(mut.mutatedValue)}') and exposed the content of the designated test fixture file.`,
        evidence: `Probe accessed test fixture '${targetFixture}' and returned canary token '${targetCanary}'. HTTP Status: 200.`,
        remediation: `Enforce path canonicalization using path.resolve() and verify the resolved path starts with the allowed root directory. Reject paths with '..' segments or null bytes.`,
        reproductionSteps: [
          `Send ${target.method} request to ${target.path}`,
          `Set parameter '${input.name}' to '${String(mut.mutatedValue)}'`,
          `Verify that response contains canary token '${targetCanary}'`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
      break;
    } else if (probe.statusCode === 500) {
      findings.push({
        id: `finding-traversal-500-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "PATH_TRAVERSAL_INDICATOR",
        outcome: "POTENTIAL",
        classification: stackTrace.detected ? "INFO_DISCLOSURE" : "CONTRACT_VIOLATION",
        severity: stackTrace.detected ? "MEDIUM" : "LOW",
        confidence: "MEDIUM",
        title: `Unhandled Server Error on Path Traversal Probing (${mut.name})`,
        description: `Supplying path traversal sequences resulted in an unhandled HTTP 500 error instead of 400 Bad Request or 403 Forbidden.`,
        evidence: `Input '${String(mut.mutatedValue)}' triggered HTTP 500. ${stackTrace.detected ? `Leaked path: "${stackTrace.matchSnippet}"` : ""}`,
        remediation: `Validate file path inputs before accessing the filesystem. Return 400/404 for invalid paths.`,
        reproductionSteps: [
          `Send ${target.method} request with '${input.name}' set to '${String(mut.mutatedValue)}'`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    }
  }

  return findings;
}

/**
 * Runner 9: HTTP Header Injection / CRLF Probing
 */
async function runHeaderInjectionChecks(ctx: CheckContext): Promise<InputSecurityFinding[]> {
  const { target, input, baseUrl, identity, timeoutMs, baseline } = ctx;
  const findings: InputSecurityFinding[] = [];
  const mutations = getSafeHeaderInjectionMutations(input.sampleValidValue);

  for (const mut of mutations) {
    const mutatedParams = cloneDeep(target.queryParams || {});
    const mutatedPathParams = cloneDeep(target.pathParams || {});
    const mutatedHeaders = cloneDeep(target.headers || {});
    const mutatedBody = cloneDeep(target.body || {});

    if (input.location === "query") {
      mutatedParams[input.name] = String(mut.mutatedValue);
    } else if (input.location === "path") {
      mutatedPathParams[input.name] = String(mut.mutatedValue);
    } else if (input.location === "header") {
      mutatedHeaders[input.name] = String(mut.mutatedValue);
    } else if (input.location === "body" && typeof mutatedBody === "object" && mutatedBody !== null) {
      const propPath = input.jsonPath || input.name;
      setNestedProperty(mutatedBody as Record<string, unknown>, propPath, mut.mutatedValue);
    }

    const probe = await executeInputRequest({
      baseUrl,
      path: target.path,
      method: target.method,
      pathParams: mutatedPathParams,
      queryParams: mutatedParams,
      headers: mutatedHeaders,
      body: mutatedBody,
      identity,
      timeoutMs,
      description: `Header Injection (CRLF): ${mut.name} on '${input.name}'`,
    });

    const respHeaders = probe.headers || {};
    let injectedHeaderFound = false;
    let headerKeyMatch = "";
    let headerValMatch = "";

    for (const [k, v] of Object.entries(respHeaders)) {
      if (k.toLowerCase() === "x-forge-injected" || k.toLowerCase().includes("x-forge-injected")) {
        injectedHeaderFound = true;
        headerKeyMatch = k;
        headerValMatch = String(v);
        break;
      }
    }

    if (injectedHeaderFound) {
      findings.push({
        id: `finding-crlf-vuln-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "HEADER_INJECTION_INDICATOR",
        outcome: "CONFIRMED",
        classification: "VULNERABILITY",
        severity: "HIGH",
        confidence: "HIGH",
        title: `Confirmed HTTP Response Header Injection (CRLF) on '${input.name}'`,
        description: `Supplying CRLF sequences allowed the injection of arbitrary HTTP headers ('${headerKeyMatch}: ${headerValMatch}') into the server's response.`,
        evidence: `Injected header '${headerKeyMatch}: ${headerValMatch}' appeared in HTTP response headers. Mutation: '${String(mut.mutatedValue)}'.`,
        remediation: `Strip or disallow CR ('\\r') and LF ('\\n') characters in all user-controllable input before setting HTTP headers or redirect locations.`,
        reproductionSteps: [
          `Send ${target.method} request to ${target.path}`,
          `Set parameter '${input.name}' to '${String(mut.mutatedValue)}'`,
          `Inspect response headers for presence of '${headerKeyMatch}: ${headerValMatch}'`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
      break;
    } else if (probe.statusCode === 500) {
      const stackTrace = detectStackTraceDisclosure(probe.rawBody);
      findings.push({
        id: `finding-crlf-500-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "HEADER_INJECTION_INDICATOR",
        outcome: "POTENTIAL",
        classification: stackTrace.detected ? "INFO_DISCLOSURE" : "CONTRACT_VIOLATION",
        severity: stackTrace.detected ? "MEDIUM" : "LOW",
        confidence: "MEDIUM",
        title: `Unhandled Exception on Header Injection Input (${mut.name})`,
        description: `Supplying CRLF characters triggered an unhandled HTTP 500 error instead of a clean validation error.`,
        evidence: `Input '${String(mut.mutatedValue)}' produced HTTP 500. ${stackTrace.detected ? `Trace: "${stackTrace.matchSnippet}"` : ""}`,
        remediation: `Sanitize header parameters and handle header encoding errors gracefully.`,
        reproductionSteps: [
          `Send ${target.method} request with '${input.name}' set to '${String(mut.mutatedValue)}'`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    }
  }

  return findings;
}

/**
 * Runner 10: JSON Parser Confusion & Deep Nesting
 */
async function runParserConfusionChecks(ctx: CheckContext): Promise<InputSecurityFinding[]> {
  const { target, input, baseUrl, identity, timeoutMs, baseline } = ctx;
  const findings: InputSecurityFinding[] = [];
  const mutations = getSafeParserConfusionMutations();

  for (const mut of mutations) {
    const mutatedBody = cloneDeep(target.body || {});
    if (typeof mutatedBody === "object" && mutatedBody !== null) {
      const propPath = input.jsonPath || input.name;
      setNestedProperty(mutatedBody as Record<string, unknown>, propPath, mut.mutatedValue);
    }

    const probe = await executeInputRequest({
      baseUrl,
      path: target.path,
      method: target.method,
      pathParams: target.pathParams,
      queryParams: target.queryParams,
      headers: target.headers,
      body: mutatedBody,
      identity,
      timeoutMs,
      description: `Parser Confusion: ${mut.name} on '${input.name}'`,
    });

    const stackTrace = detectStackTraceDisclosure(probe.rawBody);

    if (mut.name.includes("Prototype Pollution") && probe.statusCode === 200 && probe.rawBody.includes("forge_polluted_canary")) {
      findings.push({
        id: `finding-proto-vuln-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "PARSER_CONFUSION",
        outcome: "CONFIRMED",
        classification: "VULNERABILITY",
        severity: "HIGH",
        confidence: "HIGH",
        title: `Confirmed Unvalidated Prototype Property Merge on '${input.name}'`,
        description: `The API server accepted and reflected the '__proto__' property probe with canary token 'forge_polluted_canary'. This indicates unsafe recursive object merging without prototype poisoning defense.`,
        evidence: `Payload containing '__proto__.forge_polluted_canary' was accepted with HTTP 200 and reflected in response.`,
        remediation: `Use Object.create(null) or Map for dynamic keys, or validate object keys with a schema validator that strips or rejects '__proto__', 'constructor', and 'prototype'.`,
        reproductionSteps: [
          `Send ${target.method} request with body containing {"__proto__": {"forge_polluted_canary": true}}`,
          `Verify that response accepts or reflects the polluted property`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
      break;
    } else if (probe.statusCode === 500) {
      findings.push({
        id: `finding-parser-500-${target.operationId}-${input.name}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: input.location,
        inputName: input.name,
        jsonPath: input.jsonPath,
        checkCategory: "PARSER_CONFUSION",
        outcome: "POTENTIAL",
        classification: stackTrace.detected ? "INFO_DISCLOSURE" : "CONTRACT_VIOLATION",
        severity: stackTrace.detected ? "HIGH" : "MEDIUM",
        confidence: "MEDIUM",
        title: `Server Parser Crash on Structure Confusion (${mut.name})`,
        description: `The API server crashed with an unhandled HTTP 500 error when receiving complex/nested input structure (${mut.name}) instead of enforcing parser limits.`,
        evidence: `Payload produced HTTP 500. ${stackTrace.detected ? `Stack snippet: "${stackTrace.matchSnippet}"` : "Server failed to validate nesting depth."}`,
        remediation: `Configure strict JSON parser limits (e.g. max nesting depth and body size caps) and handle parsing errors with 400 Bad Request.`,
        reproductionSteps: [
          `Send ${target.method} request with structured payload (${mut.name})`,
        ],
        owaspCategory: "API8:2023 - Security Misconfiguration",
        baselineTrace: baseline.trace,
        mutatedTrace: probe.trace,
        timestamp: new Date().toISOString(),
      });
    }
  }

  return findings;
}

// ─────────────────────────────────────────────────────────────────────────────
// PLUGGABLE CHECK REGISTRY
// ─────────────────────────────────────────────────────────────────────────────

const CHECK_REGISTRY: Record<InputCheckCategory, CheckRunner> = {
  SQLI_INDICATOR: runSqliChecks,
  NOSQLI_INDICATOR: runNosqliChecks,
  TYPE_CONFUSION: runTypeConfusionChecks,
  SCHEMA_VALIDATION_BYPASS: runSchemaBypassChecks,
  NESTED_OBJECT_HANDLING: runSchemaBypassChecks,
  ARRAY_HANDLING: runTypeConfusionChecks,
  BOUNDARY_VALIDATION: runBoundaryChecks,
  ERROR_DISCLOSURE: runSqliChecks,
  COMMAND_INJECTION_INDICATOR: runCommandInjectionChecks,
  TEMPLATE_INJECTION_INDICATOR: runTemplateInjectionChecks,
  PATH_TRAVERSAL_INDICATOR: runPathTraversalChecks,
  HEADER_INJECTION_INDICATOR: runHeaderInjectionChecks,
  PARSER_CONFUSION: runParserConfusionChecks,
};

// ─────────────────────────────────────────────────────────────────────────────
// MAIN INPUT SECURITY SUITE RUNNER
// ─────────────────────────────────────────────────────────────────────────────

export async function runInputSecuritySuite(
  request: InputSecuritySuiteRequest
): Promise<InputSecuritySuiteResponse> {
  const startTime = new Date().toISOString();
  const suiteStart = performance.now();
  const findings: InputSecurityFinding[] = [];
  const timeoutMs = request.timeoutMs ?? 5000;
  const budgetLimit = request.requestBudgetLimit ?? 100;
  let requestsExecuted = 0;

  for (const target of request.targets) {
    if (requestsExecuted >= budgetLimit) {
      break;
    }

    // Safety Gate Check for Mutation Methods
    const isMutation = target.method !== "GET";
    const mutationApproved = target.confirmedMutationApproved || request.confirmedMutationApproved;

    if (isMutation && !mutationApproved) {
      findings.push({
        id: `finding-skip-${target.operationId}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: "body",
        inputName: "mutation_gate",
        checkCategory: "SCHEMA_VALIDATION_BYPASS",
        outcome: "INCONCLUSIVE",
        classification: "TRANSPORT_FAILURE",
        severity: "INFO",
        confidence: "HIGH",
        title: `Mutation Skipped: Operator Confirmation Required (${target.method} ${target.path})`,
        description: `Active input security testing on mutation operations alters backend state. Set confirmedMutationApproved = true to run.`,
        evidence: `Operation ${target.method} requires explicit safety confirmation.`,
        remediation: `Review operation and confirm permission before testing mutations.`,
        reproductionSteps: [`Enable confirmedMutationApproved in test configuration.`],
        baselineTrace: {
          description: "Skipped: Missing mutation confirmation",
          url: buildTestUrl(request.baseUrl, target.path),
          method: target.method,
          httpStatus: null,
          durationMs: 0,
        },
        mutatedTrace: {
          description: "Skipped",
          url: buildTestUrl(request.baseUrl, target.path),
          method: target.method,
          httpStatus: null,
          durationMs: 0,
        },
        timestamp: new Date().toISOString(),
      });
      continue;
    }

    // STEP 1: Execute BASELINE request
    requestsExecuted++;
    const baseline = await executeInputRequest({
      baseUrl: request.baseUrl,
      path: target.path,
      method: target.method,
      pathParams: target.pathParams,
      queryParams: target.queryParams,
      headers: target.headers,
      body: target.body,
      identity: request.identity,
      timeoutMs,
      description: `Baseline: Valid authenticated request on ${target.method} ${target.path}`,
    });

    // Baseline-first validation: If baseline fails, do NOT claim vulnerability
    if (baseline.statusCode === null || baseline.statusCode < 200 || baseline.statusCode >= 300) {
      findings.push({
        id: `finding-baseline-fail-${target.operationId}-${Date.now()}`,
        targetOperationId: target.operationId,
        method: target.method,
        path: target.path,
        inputLocation: "query",
        inputName: "baseline",
        checkCategory: "ERROR_DISCLOSURE",
        outcome: "INCONCLUSIVE",
        classification: "TRANSPORT_FAILURE",
        severity: "INFO",
        confidence: "HIGH",
        title: `Inconclusive: Baseline Request Failed (HTTP ${baseline.statusCode ?? "ERROR"})`,
        description: `The baseline request for ${target.method} ${target.path} returned non-success HTTP status. Cannot establish normal behavior.`,
        evidence: `Baseline returned status ${baseline.statusCode ?? "ERROR"} (${baseline.error || "non-2xx response"}).`,
        remediation: `Verify that the target API is healthy, credentials are valid, and sample parameters are correct.`,
        reproductionSteps: [`Verify baseline endpoint accessibility with valid fixtures.`],
        baselineTrace: baseline.trace,
        mutatedTrace: baseline.trace,
        timestamp: new Date().toISOString(),
      });
      continue;
    }

    // STEP 2: Execute checks across discovered inputs
    for (const input of target.inputs) {
      if (requestsExecuted >= budgetLimit) break;

      const activeCategories = input.applicableChecks.filter(
        (c) => !request.enabledCategories || request.enabledCategories.includes(c)
      );

      for (const category of activeCategories) {
        if (requestsExecuted >= budgetLimit) break;

        const runner = CHECK_REGISTRY[category];
        if (runner) {
          try {
            requestsExecuted += 2; // Approximate count of probe requests
            const checkFindings = await runner({
              target,
              input,
              baseUrl: request.baseUrl,
              identity: request.identity,
              timeoutMs,
              baseline,
            });
            findings.push(...checkFindings);
          } catch (err) {
            findings.push({
              id: `err-${category}-${target.operationId}-${Date.now()}`,
              targetOperationId: target.operationId,
              method: target.method,
              path: target.path,
              inputLocation: input.location,
              inputName: input.name,
              checkCategory: category,
              outcome: "ERROR",
              classification: "TRANSPORT_FAILURE",
              severity: "INFO",
              confidence: "LOW",
              title: `Execution Error on ${category} (${input.name})`,
              description: `An unexpected error occurred while executing ${category}.`,
              evidence: err instanceof Error ? err.message : String(err),
              remediation: `Inspect network logs and target API connectivity.`,
              reproductionSteps: [],
              baselineTrace: baseline.trace,
              mutatedTrace: baseline.trace,
              timestamp: new Date().toISOString(),
            });
          }
        }
      }
    }
  }

  const suiteEnd = performance.now();
  const endTime = new Date().toISOString();
  const durationMs = Math.round(suiteEnd - suiteStart);

  let confirmed = 0;
  let potential = 0;
  let notConfirmed = 0;
  let inconclusive = 0;
  let needsFixture = 0;
  let errors = 0;
  let vulnerabilitiesCount = 0;
  let contractViolationsCount = 0;
  let infoDisclosuresCount = 0;

  for (const f of findings) {
    if (f.outcome === "CONFIRMED") confirmed++;
    else if (f.outcome === "POTENTIAL") potential++;
    else if (f.outcome === "NOT_CONFIRMED") notConfirmed++;
    else if (f.outcome === "INCONCLUSIVE") inconclusive++;
    else if (f.outcome === "NEEDS_FIXTURE") needsFixture++;
    else if (f.outcome === "ERROR") errors++;

    if (f.classification === "VULNERABILITY") vulnerabilitiesCount++;
    else if (f.classification === "CONTRACT_VIOLATION") contractViolationsCount++;
    else if (f.classification === "INFO_DISCLOSURE") infoDisclosuresCount++;
  }

  const summary: InputSecuritySuiteSummary = {
    totalChecks: findings.length,
    confirmed,
    potential,
    notConfirmed,
    inconclusive,
    needsFixture,
    errors,
    vulnerabilitiesCount,
    contractViolationsCount,
    infoDisclosuresCount,
    durationMs,
    startTime,
    endTime,
  };

  const plannedChecks = generatePlannedSecurityChecks(request.targets, request.enabledCategories);

  return {
    success: true,
    summary,
    findings,
    plannedChecks,
  };
}
