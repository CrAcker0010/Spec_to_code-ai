/**
 * API Forge — OpenAPI Endpoint & Operation Discovery Engine
 *
 * Traverses an OpenAPI document to discover:
 * - HTTP methods and path routes
 * - Path, query, and header parameters
 * - Request body schemas and generated sample fixtures
 * - Response schemas by status code
 * - Security requirements and operation categorization
 */

import type { HttpMethod } from "../tester/types";
import type {
  DiscoveredOperation,
  DiscoveredParameter,
  DiscoveredRequestBody,
  DiscoveredResponse,
  DiscoveredHeader,
  OpenApiSpecSummary,
} from "./types";
import type { ParsedOpenApiDocument } from "./parser";

const HTTP_METHODS: HttpMethod[] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/**
 * Generates a realistic sample value from a JSON schema for test fixtures.
 */
export function generateSampleFromSchema(schema?: Record<string, unknown>, fieldName = "value", depth = 0): unknown {
  if (!schema || typeof schema !== "object" || depth > 5) {
    return `sample_${fieldName}`;
  }

  // 1. Example or default
  if (schema["example"] !== undefined) return schema["example"];
  if (schema["default"] !== undefined) return schema["default"];

  // 2. Enum
  if (Array.isArray(schema["enum"]) && schema["enum"].length > 0) {
    return schema["enum"][0];
  }

  // 3. OneOf / AnyOf
  if (Array.isArray(schema["oneOf"]) && schema["oneOf"].length > 0) {
    return generateSampleFromSchema(schema["oneOf"][0] as Record<string, unknown>, fieldName, depth + 1);
  }
  if (Array.isArray(schema["anyOf"]) && schema["anyOf"].length > 0) {
    return generateSampleFromSchema(schema["anyOf"][0] as Record<string, unknown>, fieldName, depth + 1);
  }

  // 4. Handle type
  let type = schema["type"];
  if (Array.isArray(type)) {
    type = type.find((t) => t !== "null") || "string";
  }

  switch (type) {
    case "string": {
      const format = schema["format"];
      if (format === "email") return "user@example.com";
      if (format === "uuid") return "123e4567-e89b-12d3-a456-426614174000";
      if (format === "date" || format === "date-time") return new Date().toISOString();
      if (format === "uri" || format === "url") return "https://api.example.com";
      return `test_${fieldName}`;
    }

    case "integer": {
      if (typeof schema["minimum"] === "number") return schema["minimum"];
      return 1;
    }

    case "number": {
      if (typeof schema["minimum"] === "number") return schema["minimum"];
      return 10.5;
    }

    case "boolean": {
      return true;
    }

    case "array": {
      const itemsSchema = schema["items"] as Record<string, unknown> | undefined;
      return [generateSampleFromSchema(itemsSchema, `${fieldName}_item`, depth + 1)];
    }

    case "object": {
      const properties = (schema["properties"] || {}) as Record<string, Record<string, unknown>>;
      const sampleObj: Record<string, unknown> = {};
      for (const [propName, propSchema] of Object.entries(properties)) {
        sampleObj[propName] = generateSampleFromSchema(propSchema, propName, depth + 1);
      }
      return sampleObj;
    }

    default:
      if (schema["properties"]) {
        return generateSampleFromSchema({ ...schema, type: "object" }, fieldName, depth);
      }
      return `sample_${fieldName}`;
  }
}

/**
 * Extracts and normalizes parameters from an OpenAPI parameter array.
 */
function extractParameters(rawParams: unknown[]): DiscoveredParameter[] {
  const result: DiscoveredParameter[] = [];

  for (const raw of rawParams) {
    if (!raw || typeof raw !== "object") continue;
    const p = raw as Record<string, unknown>;

    const name = typeof p["name"] === "string" ? p["name"] : "";
    const inLocation = typeof p["in"] === "string" ? (p["in"] as DiscoveredParameter["in"]) : "query";
    if (!name) continue;

    const schema = (p["schema"] || {}) as Record<string, unknown>;
    const example = p["example"] || generateSampleFromSchema(schema, name);

    result.push({
      name,
      in: inLocation,
      required: p["required"] === true || inLocation === "path",
      description: typeof p["description"] === "string" ? p["description"] : undefined,
      schema,
      example,
    });
  }

  return result;
}

/**
 * Discovers all documented endpoints and operations from an OpenAPI document.
 */
export function discoverOperations(doc: ParsedOpenApiDocument): OpenApiSpecSummary {
  const operations: DiscoveredOperation[] = [];
  const paths = doc.paths || {};

  // Extract global security requirements
  const globalSecurity = Array.isArray(doc.raw["security"])
    ? (doc.raw["security"] as Array<Record<string, string[]>>)
    : undefined;

  // Extract security schemes from components
  const securitySchemes = (doc.components?.securitySchemes ||
    (doc.raw["components"] as Record<string, unknown> | undefined)?.securitySchemes) as
    | Record<string, unknown>
    | undefined;

  for (const [pathStr, pathItemRaw] of Object.entries(paths)) {
    if (!pathItemRaw || typeof pathItemRaw !== "object") continue;
    const pathItem = pathItemRaw as Record<string, unknown>;

    // Shared path-level parameters
    const pathLevelParams = Array.isArray(pathItem["parameters"])
      ? extractParameters(pathItem["parameters"])
      : [];

    for (const [methodKey, opObjRaw] of Object.entries(pathItem)) {
      const upperMethod = methodKey.toUpperCase() as HttpMethod;
      if (!HTTP_METHODS.includes(upperMethod) || !opObjRaw || typeof opObjRaw !== "object") {
        continue;
      }

      const opObj = opObjRaw as Record<string, unknown>;

      // Operation ID
      const operationId =
        typeof opObj["operationId"] === "string"
          ? opObj["operationId"]
          : `${upperMethod.toLowerCase()}_${pathStr.replace(/[^a-zA-Z0-9]/g, "_")}`;

      const summary =
        typeof opObj["summary"] === "string"
          ? opObj["summary"]
          : `${upperMethod} ${pathStr}`;

      const description =
        typeof opObj["description"] === "string" ? opObj["description"] : undefined;

      const tags = Array.isArray(opObj["tags"])
        ? (opObj["tags"].filter((t) => typeof t === "string") as string[])
        : [];

      // Combine path-level and operation-level parameters (operation overrides path)
      const opLevelParams = Array.isArray(opObj["parameters"])
        ? extractParameters(opObj["parameters"])
        : [];

      const paramMap = new Map<string, DiscoveredParameter>();
      for (const p of pathLevelParams) paramMap.set(`${p.in}:${p.name}`, p);
      for (const p of opLevelParams) paramMap.set(`${p.in}:${p.name}`, p);
      const combinedParams = Array.from(paramMap.values());

      // Request Body
      let requestBody: DiscoveredRequestBody | undefined = undefined;
      if (opObj["requestBody"] && typeof opObj["requestBody"] === "object") {
        const rb = opObj["requestBody"] as Record<string, unknown>;
        const content = (rb["content"] || {}) as Record<string, Record<string, unknown>>;
        const contentTypes = Object.keys(content);

        const primaryContent = content["application/json"] || content[contentTypes[0]] || {};
        const rbSchema = (primaryContent["schema"] || {}) as Record<string, unknown>;
        const sampleBody = generateSampleFromSchema(rbSchema, "body");

        requestBody = {
          required: rb["required"] === true,
          contentTypes,
          schema: rbSchema,
          sampleBody,
        };
      }

      // Responses
      const responses: Record<string, DiscoveredResponse> = {};
      const rawResponses = (opObj["responses"] || {}) as Record<string, Record<string, unknown>>;

      for (const [statusCode, resObjRaw] of Object.entries(rawResponses)) {
        if (!resObjRaw || typeof resObjRaw !== "object") continue;
        const resObj = resObjRaw as Record<string, unknown>;

        const resContent = (resObj["content"] || {}) as Record<string, Record<string, unknown>>;
        const contentTypes = Object.keys(resContent);
        const primaryResContent = resContent["application/json"] || resContent[contentTypes[0]] || {};
        const resSchema = primaryResContent["schema"] as Record<string, unknown> | undefined;

        // Response headers
        const headers: Record<string, DiscoveredHeader> = {};
        if (resObj["headers"] && typeof resObj["headers"] === "object") {
          for (const [hName, hObjRaw] of Object.entries(resObj["headers"] as Record<string, Record<string, unknown>>)) {
            if (hObjRaw && typeof hObjRaw === "object") {
              headers[hName.toLowerCase()] = {
                name: hName,
                required: hObjRaw["required"] === true,
                description: typeof hObjRaw["description"] === "string" ? hObjRaw["description"] : undefined,
                schema: hObjRaw["schema"] as Record<string, unknown> | undefined,
              };
            }
          }
        }

        responses[statusCode] = {
          statusCode,
          description: typeof resObj["description"] === "string" ? resObj["description"] : "",
          contentTypes,
          schema: resSchema,
          headers: Object.keys(headers).length > 0 ? headers : undefined,
        };
      }

      const isReadOnly = upperMethod === "GET";
      const isDestructive = upperMethod === "DELETE";
      const requiresStateChange = ["POST", "PUT", "PATCH", "DELETE"].includes(upperMethod);

      // Determine security: operation-level override if specified, otherwise inherit global
      const operationSecurity = Array.isArray(opObj["security"])
        ? (opObj["security"] as Array<Record<string, string[]>>)
        : globalSecurity;

      const deprecated = opObj["deprecated"] === true;

      operations.push({
        operationId,
        method: upperMethod,
        path: pathStr,
        summary,
        description,
        tags,
        parameters: combinedParams,
        requestBody,
        responses,
        security: operationSecurity,
        isReadOnly,
        isDestructive,
        requiresStateChange,
        deprecated,
        source: "discovered",
      });
    }
  }

  return {
    title: doc.title,
    version: doc.version,
    openapiVersion: doc.openapiVersion,
    description: doc.description,
    totalPaths: Object.keys(paths).length,
    totalOperations: operations.length,
    operations,
    servers: doc.servers,
    securitySchemes,
    globalSecurity,
  };
}
