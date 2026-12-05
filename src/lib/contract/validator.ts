/**
 * API Forge — OpenAPI Contract Validation Engine
 *
 * Performs strict validation of:
 * - Request parameters, headers, and request bodies before transmission
 * - Response status codes, headers, and content types
 * - Response JSON schemas using Ajv with deep path error mapping
 *   (e.g. "response.body.books[0].price: Expected number, got string")
 */

import Ajv, { type ErrorObject } from "ajv";
import Ajv2020 from "ajv/dist/2020";
import addFormats from "ajv-formats";
import type {
  DiscoveredOperation,
  DiscoveredResponse,
  ContractValidationMismatch,
} from "./types";
import type { TransportResponse } from "../tester/transport";
import { getByPath } from "../tester/assertions";

// Shared Ajv instances (OpenAPI 3.0 draft-07 and OpenAPI 3.1 2020-12)
const ajv30 = new Ajv({
  allErrors: true,
  strict: false,
  validateFormats: true,
  discriminator: true,
});
addFormats(ajv30);

const ajv31 = new Ajv2020({
  allErrors: true,
  strict: false,
  validateFormats: true,
  discriminator: true,
});
addFormats(ajv31);

/**
 * Converts an Ajv instancePath into human-friendly dot/bracket notation.
 * e.g. "/books/0/price" -> "response.body.books[0].price"
 */
export function formatInstancePath(prefix: string, instancePath: string): string {
  if (!instancePath || instancePath === "/") {
    return prefix;
  }

  const parts = instancePath.split("/").filter(Boolean);
  let result = prefix;

  for (const part of parts) {
    if (/^\d+$/.test(part)) {
      result += `[${part}]`;
    } else {
      result += `.${part}`;
    }
  }

  return result;
}

/**
 * Formats an Ajv ErrorObject into a standardized ContractValidationMismatch.
 */
function mapAjvErrorToMismatch(
  err: ErrorObject,
  prefix: string,
  dataObj: unknown
): ContractValidationMismatch {
  let location = formatInstancePath(prefix, err.instancePath);
  let expected: unknown = err.params;
  let message = err.message || "Schema constraint violation";

  // Find actual value if possible
  const relativePath = err.instancePath.replace(/^\//, "").replace(/\//g, ".");
  let actual: unknown = relativePath ? getByPath(dataObj, relativePath) : dataObj;

  switch (err.keyword) {
    case "required": {
      const missing = (err.params as { missingProperty?: string }).missingProperty;
      if (missing) {
        location = `${location}.${missing}`;
        expected = "required property to be present";
        actual = undefined;
        message = `Required property '${missing}' is missing`;
      }
      break;
    }

    case "type": {
      const expType = (err.params as { type?: string }).type;
      expected = expType;
      const actualType = actual === null ? "null" : Array.isArray(actual) ? "array" : typeof actual;
      message = `Expected type '${expType}', but received '${actualType}'`;
      break;
    }

    case "additionalProperties": {
      const extraProp = (err.params as { additionalProperty?: string }).additionalProperty;
      if (extraProp) {
        location = `${location}.${extraProp}`;
        expected = "property not allowed";
        message = `Additional property '${extraProp}' is not allowed by schema`;
      }
      break;
    }

    case "enum": {
      const allowed = (err.params as { allowedValues?: unknown[] }).allowedValues;
      expected = allowed;
      message = `Value must be one of [${(allowed || []).map((v) => JSON.stringify(v)).join(", ")}]`;
      break;
    }

    case "minimum":
    case "maximum": {
      message = `Value ${err.message}`;
      break;
    }

    case "minLength":
    case "maxLength": {
      message = `String length ${err.message}`;
      break;
    }
  }

  return {
    location,
    expected,
    actual,
    message,
    severity: "error",
  };
}

/**
 * Validates data against a JSON schema using Ajv.
 */
export function validateJsonSchema(
  schema: Record<string, unknown>,
  data: unknown,
  prefix: string,
  openapiVersion = "3.1.0"
): ContractValidationMismatch[] {
  const mismatches: ContractValidationMismatch[] = [];

  // Determine Ajv instance based on OpenAPI version
  const validatorEngine = openapiVersion.startsWith("3.0") ? ajv30 : ajv31;

  try {
    const validate = validatorEngine.compile(schema);
    const valid = validate(data);

    if (!valid && validate.errors) {
      for (const err of validate.errors) {
        mismatches.push(mapAjvErrorToMismatch(err, prefix, data));
      }
    }
  } catch (compilationErr) {
    // If schema compilation fails (e.g. unknown construct or unsupported format)
    mismatches.push({
      location: prefix,
      expected: "Valid JSON Schema",
      actual: schema,
      message: `Schema compiler error: ${compilationErr instanceof Error ? compilationErr.message : "Invalid schema syntax"}`,
      severity: "error",
    });
  }

  return mismatches;
}

/**
 * Validates an actual HTTP response against the operation's documented OpenAPI responses.
 */
export function validateResponseContract(
  operation: DiscoveredOperation,
  response: TransportResponse,
  openapiVersion = "3.1.0"
): { valid: boolean; mismatches: ContractValidationMismatch[] } {
  const mismatches: ContractValidationMismatch[] = [];

  const statusStr = String(response.statusCode);
  const statusGroup = `${statusStr.charAt(0)}XX`;

  // 1. Locate matching documented response definition
  let matchedResponseDef: DiscoveredResponse | undefined =
    operation.responses[statusStr] ||
    operation.responses[statusGroup] ||
    operation.responses["default"];

  if (!matchedResponseDef) {
    const documentedCodes = Object.keys(operation.responses).join(", ") || "(none documented)";
    mismatches.push({
      location: "response.status",
      expected: `One of [${documentedCodes}]`,
      actual: response.statusCode,
      message: `HTTP Status Code ${response.statusCode} is not documented in OpenAPI contract. Expected one of: [${documentedCodes}].`,
      severity: "error",
    });
  }

  // If no response spec is found at all, we can only report the status mismatch
  if (!matchedResponseDef) {
    return { valid: false, mismatches };
  }

  // 2. Validate Content-Type
  const actualContentType = (response.headers["content-type"] || "").toLowerCase();
  const documentedContentTypes = matchedResponseDef.contentTypes || [];

  if (documentedContentTypes.length > 0 && response.statusCode !== 204) {
    const matchedCt = documentedContentTypes.some((ct) => actualContentType.includes(ct.toLowerCase()));
    if (!matchedCt) {
      mismatches.push({
        location: 'response.headers["content-type"]',
        expected: documentedContentTypes.join(" or "),
        actual: response.headers["content-type"] || "(missing)",
        message: `Expected Content-Type to match '${documentedContentTypes.join(" or ")}', but received '${response.headers["content-type"] || "none"}'.`,
        severity: "error",
      });
    }
  }

  // 3. Validate Response Headers
  if (matchedResponseDef.headers) {
    for (const [hName, hDef] of Object.entries(matchedResponseDef.headers)) {
      const actualVal = response.headers[hName.toLowerCase()];
      if (hDef.required && (actualVal === undefined || actualVal === null)) {
        mismatches.push({
          location: `response.headers["${hName}"]`,
          expected: "Required header present",
          actual: undefined,
          message: `Required response header '${hName}' is missing.`,
          severity: "error",
        });
      }
    }
  }

  // 4. Validate Response Body Schema
  if (matchedResponseDef.schema) {
    // If status 204 No Content, body must be empty
    if (response.statusCode === 204) {
      if (response.rawBody.trim().length > 0) {
        mismatches.push({
          location: "response.body",
          expected: "Empty body for 204 No Content",
          actual: response.rawBody.slice(0, 100),
          message: "HTTP 204 No Content response must not include a message body.",
          severity: "error",
        });
      }
    } else {
      if (!response.preview.isJson && response.rawBody.trim().length > 0) {
        mismatches.push({
          location: "response.body",
          expected: "Valid JSON matching response schema",
          actual: response.rawBody.slice(0, 200),
          message: "Response body was not valid JSON but schema is defined.",
          severity: "error",
        });
      } else {
        const bodyMismatches = validateJsonSchema(
          matchedResponseDef.schema,
          response.jsonBody,
          "response.body",
          openapiVersion
        );
        mismatches.push(...bodyMismatches);
      }
    }
  }

  return {
    valid: mismatches.length === 0,
    mismatches,
  };
}

/**
 * Validates request parameters and body before sending.
 */
export function validateRequestContract(
  operation: DiscoveredOperation,
  params: {
    pathParams?: Record<string, string | number>;
    queryParams?: Record<string, string | number | boolean>;
    headers?: Record<string, string>;
    body?: unknown;
  },
  openapiVersion = "3.1.0"
): { valid: boolean; mismatches: ContractValidationMismatch[]; isConfigurationError: boolean } {
  const mismatches: ContractValidationMismatch[] = [];
  let isConfigurationError = false;

  // 1. Check path parameters
  for (const p of operation.parameters) {
    if (p.in === "path") {
      const val = params.pathParams?.[p.name];
      if (val === undefined || val === null || String(val).trim() === "") {
        mismatches.push({
          location: `request.params.path["${p.name}"]`,
          expected: "Value provided for required path parameter",
          actual: undefined,
          message: `Missing required path parameter '{${p.name}}'. Please supply a fixture value before testing.`,
          severity: "error",
        });
        isConfigurationError = true;
      }
    }

    if (p.in === "query" && p.required) {
      const val = params.queryParams?.[p.name];
      if (val === undefined || val === null) {
        mismatches.push({
          location: `request.params.query["${p.name}"]`,
          expected: "Required query parameter",
          actual: undefined,
          message: `Required query parameter '${p.name}' is missing.`,
          severity: "error",
        });
        isConfigurationError = true;
      }
    }

    if (p.in === "header" && p.required) {
      const val = params.headers?.[p.name.toLowerCase()];
      if (val === undefined || val === null) {
        mismatches.push({
          location: `request.headers["${p.name}"]`,
          expected: "Required header parameter",
          actual: undefined,
          message: `Required header '${p.name}' is missing.`,
          severity: "error",
        });
        isConfigurationError = true;
      }
    }
  }

  // 2. Check request body if required
  if (operation.requestBody?.required) {
    if (params.body === undefined || params.body === null) {
      mismatches.push({
        location: "request.body",
        expected: "Required request body",
        actual: undefined,
        message: "Request body is marked as required by OpenAPI specification, but none was provided.",
        severity: "error",
      });
      isConfigurationError = true;
    }
  }

  // 3. If body is provided and schema exists, validate against schema
  if (params.body !== undefined && operation.requestBody?.schema) {
    const bodyMismatches = validateJsonSchema(
      operation.requestBody.schema,
      params.body,
      "request.body",
      openapiVersion
    );
    mismatches.push(...bodyMismatches);
  }

  return {
    valid: mismatches.length === 0,
    mismatches,
    isConfigurationError,
  };
}
