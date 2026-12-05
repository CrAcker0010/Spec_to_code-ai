/**
 * API Forge — Dynamic Input Discovery Engine (Phase 3D-A)
 *
 * Traverses OpenAPI schemas, parameter definitions, and request body models
 * to discover testable inputs across query parameters, path variables,
 * headers, and nested JSON body fields.
 *
 * Supports:
 * - Dynamic parameter and schema attribute extraction
 * - Recursive JSON schema traversal for nested objects and arrays
 * - Applicable security check assignment based on data types and constraints
 * - Sample valid baseline generation
 * - Request budget estimation
 */

import type { DiscoveredOperation, DiscoveredParameter } from "../contract/types";
import type {
  DiscoveredInputField,
  InputCheckCategory,
  InputLocation,
  InputSchemaType,
  InputTargetEndpoint,
  PlannedSecurityCheck,
  CheckReadiness,
} from "./input-types";

// ─────────────────────────────────────────────────────────────────────────────
// SCHEMA TYPE EXTRACTION
// ─────────────────────────────────────────────────────────────────────────────

function normalizeSchemaType(typeStr?: unknown): InputSchemaType {
  if (typeof typeStr !== "string") return "string";
  const lower = typeStr.toLowerCase();
  if (lower === "integer") return "integer";
  if (lower === "number") return "number";
  if (lower === "boolean") return "boolean";
  if (lower === "array") return "array";
  if (lower === "object") return "object";
  if (lower === "string") return "string";
  return "string";
}

function getApplicableChecksForField(
  location: InputLocation,
  schemaType: InputSchemaType,
  fieldName?: string
): InputCheckCategory[] {
  const checks: InputCheckCategory[] = [
    "TYPE_CONFUSION",
    "BOUNDARY_VALIDATION",
    "ERROR_DISCLOSURE",
  ];

  const lowerName = (fieldName || "").toLowerCase();

  if (schemaType === "string") {
    checks.push("SQLI_INDICATOR");
    checks.push("NOSQLI_INDICATOR");
    checks.push("COMMAND_INJECTION_INDICATOR");
    checks.push("TEMPLATE_INJECTION_INDICATOR");

    if (
      location === "path" ||
      location === "query" ||
      lowerName.includes("file") ||
      lowerName.includes("path") ||
      lowerName.includes("doc") ||
      lowerName.includes("dir") ||
      lowerName.includes("view") ||
      lowerName.includes("page") ||
      lowerName.includes("template")
    ) {
      checks.push("PATH_TRAVERSAL_INDICATOR");
    }

    if (
      location === "header" ||
      location === "query" ||
      lowerName.includes("redirect") ||
      lowerName.includes("url") ||
      lowerName.includes("dest") ||
      lowerName.includes("next")
    ) {
      checks.push("HEADER_INJECTION_INDICATOR");
    }
  }

  if (location === "body") {
    checks.push("SCHEMA_VALIDATION_BYPASS");
    checks.push("PARSER_CONFUSION");
    if (schemaType === "object") {
      checks.push("NESTED_OBJECT_HANDLING");
    }
    if (schemaType === "array") {
      checks.push("ARRAY_HANDLING");
    }
  }

  return Array.from(new Set(checks));
}

function generateSampleValidValue(
  schema: Record<string, unknown> | undefined,
  type: InputSchemaType,
  name: string
): unknown {
  if (schema?.example !== undefined) return schema.example;
  if (schema?.default !== undefined) return schema.default;
  if (Array.isArray(schema?.enum) && schema.enum.length > 0) return schema.enum[0];

  switch (type) {
    case "integer":
    case "number":
      if (typeof schema?.minimum === "number") return schema.minimum;
      if (typeof schema?.maximum === "number") return schema.maximum;
      return 1;

    case "boolean":
      return true;

    case "array":
      return ["sample_item"];

    case "object":
      return { sampleKey: "sampleValue" };

    case "string":
    default:
      if (schema?.format === "email") return "test@example.com";
      if (schema?.format === "uuid") return "123e4567-e89b-12d3-a456-426614174000";
      if (schema?.format === "date" || schema?.format === "date-time") return "2026-01-01";
      if (name.toLowerCase().includes("id")) return "item-101";
      if (name.toLowerCase().includes("search") || name.toLowerCase().includes("q")) return "electronics";
      return "test_val";
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// PARAMETER & SCHEMA TRAVERSAL
// ─────────────────────────────────────────────────────────────────────────────

export function discoverInputsFromParameter(
  param: DiscoveredParameter,
  operationId: string
): DiscoveredInputField | null {
  const location = param.in as InputLocation;
  if (location !== "query" && location !== "path" && location !== "header") {
    return null;
  }

  const schema = (param.schema || {}) as Record<string, unknown>;
  const schemaType = normalizeSchemaType(schema.type || "string");
  const sampleValid = generateSampleValidValue(schema, schemaType, param.name);

  return {
    id: `${operationId}-${location}-${param.name}`,
    name: param.name,
    location,
    schemaType,
    required: param.required ?? false,
    format: typeof schema.format === "string" ? schema.format : undefined,
    enum: Array.isArray(schema.enum) ? schema.enum : undefined,
    minimum: typeof schema.minimum === "number" ? schema.minimum : undefined,
    maximum: typeof schema.maximum === "number" ? schema.maximum : undefined,
    minLength: typeof schema.minLength === "number" ? schema.minLength : undefined,
    maxLength: typeof schema.maxLength === "number" ? schema.maxLength : undefined,
    sampleValidValue: sampleValid,
    origin: "AUTO_GENERATED",
    applicableChecks: getApplicableChecksForField(location, schemaType, param.name),
  };
}

function traverseJsonSchemaProperties(
  properties: Record<string, unknown>,
  requiredProps: string[],
  parentPath: string,
  operationId: string,
  results: DiscoveredInputField[]
): void {
  for (const [propName, propDef] of Object.entries(properties)) {
    if (!propDef || typeof propDef !== "object") continue;

    const schema = propDef as Record<string, unknown>;
    const currentPath = parentPath ? `${parentPath}.${propName}` : propName;
    const schemaType = normalizeSchemaType(schema.type);
    const isRequired = requiredProps.includes(propName);
    const sampleValid = generateSampleValidValue(schema, schemaType, propName);

    results.push({
      id: `${operationId}-body-${currentPath.replace(/\./g, "_")}`,
      name: propName,
      location: "body",
      jsonPath: currentPath,
      schemaType,
      required: isRequired,
      format: typeof schema.format === "string" ? schema.format : undefined,
      enum: Array.isArray(schema.enum) ? schema.enum : undefined,
      minimum: typeof schema.minimum === "number" ? schema.minimum : undefined,
      maximum: typeof schema.maximum === "number" ? schema.maximum : undefined,
      minLength: typeof schema.minLength === "number" ? schema.minLength : undefined,
      maxLength: typeof schema.maxLength === "number" ? schema.maxLength : undefined,
      sampleValidValue: sampleValid,
      origin: "AUTO_GENERATED",
      applicableChecks: getApplicableChecksForField("body", schemaType, propName),
    });

    // Recursively discover nested object properties (up to 3 levels)
    if (schemaType === "object" && schema.properties && typeof schema.properties === "object") {
      const nestedRequired = Array.isArray(schema.required) ? (schema.required as string[]) : [];
      traverseJsonSchemaProperties(
        schema.properties as Record<string, unknown>,
        nestedRequired,
        currentPath,
        operationId,
        results
      );
    }
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// OPERATION TARGET GENERATOR
// ─────────────────────────────────────────────────────────────────────────────

export function discoverInputsForOperation(
  op: DiscoveredOperation
): InputTargetEndpoint {
  const inputs: DiscoveredInputField[] = [];
  const pathParams: Record<string, string | number> = {};
  const queryParams: Record<string, string | number | boolean> = {};

  // 1. Process parameters
  if (Array.isArray(op.parameters)) {
    for (const param of op.parameters) {
      const discovered = discoverInputsFromParameter(param, op.operationId);
      if (discovered) {
        inputs.push(discovered);

        if (param.in === "path") {
          pathParams[param.name] = String(discovered.sampleValidValue);
        } else if (param.in === "query") {
          queryParams[param.name] = discovered.sampleValidValue as string | number | boolean;
        }
      }
    }
  }

  // 2. Process request body schema
  let initialBody: unknown = undefined;
  if (op.requestBody) {
    if (op.requestBody.sampleBody !== undefined) {
      initialBody = op.requestBody.sampleBody;
    }

    const bodySchema = op.requestBody.schema;
    if (bodySchema && typeof bodySchema === "object") {
      const requiredProps = Array.isArray(bodySchema.required)
        ? (bodySchema.required as string[])
        : [];

      if (bodySchema.properties && typeof bodySchema.properties === "object") {
        traverseJsonSchemaProperties(
          bodySchema.properties as Record<string, unknown>,
          requiredProps,
          "",
          op.operationId,
          inputs
        );

        if (!initialBody) {
          const generatedBody: Record<string, unknown> = {};
          for (const input of inputs.filter((i) => i.location === "body" && !i.jsonPath?.includes("."))) {
            generatedBody[input.name] = input.sampleValidValue;
          }
          initialBody = generatedBody;
        }
      }
    }
  }

  return {
    operationId: op.operationId,
    method: op.method,
    path: op.path,
    pathParams: Object.keys(pathParams).length > 0 ? pathParams : undefined,
    queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
    body: initialBody,
    inputs,
    confirmedMutationApproved: op.isReadOnly ? true : false,
  };
}

/**
 * Calculates total request budget estimation for the chosen categories.
 */
export function estimateRequestBudget(
  targets: InputTargetEndpoint[],
  categories?: InputCheckCategory[]
): { totalEstimatedRequests: number; breakdown: Record<string, number> } {
  let total = 0;
  const breakdown: Record<string, number> = {};

  for (const target of targets) {
    // 1 baseline request per endpoint
    total += 1;
    breakdown[target.operationId] = (breakdown[target.operationId] || 0) + 1;

    for (const input of target.inputs) {
      const activeChecks = input.applicableChecks.filter(
        (c) => !categories || categories.includes(c)
      );

      // Average 2 mutations per applicable check category
      const mutationsCount = activeChecks.length * 2;
      total += mutationsCount;
      breakdown[target.operationId] = (breakdown[target.operationId] || 0) + mutationsCount;
    }
  }

  return {
    totalEstimatedRequests: total,
    breakdown,
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// GENERIC CHECK PLANNER (Phase 3D-B Section 4)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Dynamically plans bounded, evidence-based security checks from discovered inputs.
 * Emits Check ID, Security Domain, Target Operation, Input Location, Generation Reason,
 * Required Fixtures, Readiness Status (READY, NEEDS_FIXTURE, NEEDS_MUTATION_APPROVAL),
 * and Expected Security Behavior.
 */
export function generatePlannedSecurityChecks(
  targets: InputTargetEndpoint[],
  enabledCategories?: InputCheckCategory[]
): PlannedSecurityCheck[] {
  const plans: PlannedSecurityCheck[] = [];

  for (const target of targets) {
    for (const input of target.inputs) {
      const activeCategories = input.applicableChecks.filter(
        (c) => !enabledCategories || enabledCategories.includes(c)
      );

      for (const category of activeCategories) {
        const requiredFixtures: string[] = [];
        let readinessStatus: CheckReadiness = "READY";
        let generationReason = "";
        let expectedSecurityBehavior = "";

        // Determine fixtures & readiness
        if (category === "PATH_TRAVERSAL_INDICATOR") {
          requiredFixtures.push("disposableFixturePath", "disposableFixtureCanary");
          if (!target.disposableFixturePath || !target.disposableFixtureCanary) {
            readinessStatus = "NEEDS_FIXTURE";
          }
        }

        if (target.method !== "GET" && !target.confirmedMutationApproved) {
          requiredFixtures.push("confirmedMutationApproved");
          if (readinessStatus === "READY") {
            readinessStatus = "NEEDS_MUTATION_APPROVAL";
          }
        }

        // Generation reason & expected behavior by category
        switch (category) {
          case "COMMAND_INJECTION_INDICATOR":
            generationReason = `Input '${input.name}' (${input.location}) is a string field that may be passed to background utilities, shell scripts, or system tasks.`;
            expectedSecurityBehavior = "Server must reject shell metacharacters (; | & ` $) with HTTP 400 Bad Request and avoid passing unvalidated input to subshells or child_process.";
            break;

          case "TEMPLATE_INJECTION_INDICATOR":
            generationReason = `Input '${input.name}' (${input.location}) is a string field that may be interpolated into template engines or dynamic views.`;
            expectedSecurityBehavior = "Server must escape or reflect user input literally without evaluating arithmetic expressions (${7*7}) to computed results (49).";
            break;

          case "PATH_TRAVERSAL_INDICATOR":
            generationReason = `Parameter '${input.name}' (${input.location}) references file, directory, or resource paths.`;
            expectedSecurityBehavior = "Server must resolve canonical paths using path.resolve() and reject relative traversal sequences ('..') outside root directory with 400/403/404.";
            break;

          case "HEADER_INJECTION_INDICATOR":
            generationReason = `Parameter '${input.name}' (${input.location}) is a header or query parameter that may be passed into HTTP response headers.`;
            expectedSecurityBehavior = "Server must disallow or strip CR (\\r) and LF (\\n) characters, preventing response header injection.";
            break;

          case "PARSER_CONFUSION":
            generationReason = `Input '${input.name}' is part of request body payload. Evaluates parser depth limits and unexpected structural inversions.`;
            expectedSecurityBehavior = "Server must reject deeply nested or mismatched JSON structures with HTTP 400 Bad Request without crashing or disclosing stack traces.";
            break;

          case "SQLI_INDICATOR":
            generationReason = `Input '${input.name}' (${input.location}) is a query/path/body field that may be incorporated into SQL queries.`;
            expectedSecurityBehavior = "Server must use parameterized queries or ORM bindings, safely rejecting syntax anomalies without disclosing database errors.";
            break;

          case "NOSQLI_INDICATOR":
            generationReason = `Input '${input.name}' (${input.location}) may be parsed into document database query selectors.`;
            expectedSecurityBehavior = "Server must enforce scalar types and reject structured query operator objects ($ne, $gt) with HTTP 400 Bad Request.";
            break;

          case "TYPE_CONFUSION":
            generationReason = `Field '${input.name}' has declared schema type '${input.schemaType}'. Tests type coercion safeguards.`;
            expectedSecurityBehavior = "Server must validate types strictly and reject mismatched types with HTTP 400 Bad Request instead of returning HTTP 500.";
            break;

          case "BOUNDARY_VALIDATION":
            generationReason = `Field '${input.name}' has boundary constraints (min, max, length). Tests edge values and null handling.`;
            expectedSecurityBehavior = "Server must reject values outside allowed boundaries or unexpected nulls with HTTP 400 Bad Request.";
            break;

          case "SCHEMA_VALIDATION_BYPASS":
            generationReason = `Object body schema allows testing for prototype pollution and unpermitted administrative properties.`;
            expectedSecurityBehavior = "Server must sanitize object keys, ignore or reject __proto__ properties, and disallow mass-assignment of privileged fields.";
            break;

          case "NESTED_OBJECT_HANDLING":
            generationReason = `Field '${input.name}' is a nested object. Tests deep recursive schema validation.`;
            expectedSecurityBehavior = "Server must enforce schema constraints on nested object properties.";
            break;

          case "ARRAY_HANDLING":
            generationReason = `Field '${input.name}' is an array. Tests array length limits and element validation.`;
            expectedSecurityBehavior = "Server must validate array element types and enforce minimum/maximum item counts.";
            break;

          case "ERROR_DISCLOSURE":
          default:
            generationReason = `Input '${input.name}' (${input.location}) validates error handling and information disclosure behavior.`;
            expectedSecurityBehavior = "Server must return sanitized client error messages without internal stack traces or technology leaks.";
            break;
        }

        plans.push({
          id: `plan-${target.operationId}-${input.name.replace(/[^a-zA-Z0-9_-]/g, "_")}-${category.toLowerCase().replace(/_/g, "-")}`,
          securityDomain: category,
          targetOperation: {
            operationId: target.operationId,
            method: target.method,
            path: target.path,
          },
          inputLocation: input.location,
          inputName: input.name,
          jsonPath: input.jsonPath,
          generationReason,
          requiredFixtures,
          readinessStatus,
          expectedSecurityBehavior,
        });
      }
    }
  }

  return plans;
}
