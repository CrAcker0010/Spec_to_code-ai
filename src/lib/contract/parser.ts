/**
 * API Forge — OpenAPI Document Parser & Secure $ref Resolver
 *
 * Implements:
 * - OpenAPI 3.0.x and 3.1.x validation
 * - JSON and YAML dual format support
 * - Document size boundary checks (max 5MB)
 * - Safe internal $ref resolution with circular reference defense
 * - Rejection of external and file-based $ref targets
 * - Schema normalization between 3.0 nullable and 3.1 type arrays
 */

import YAML from "yaml";

const MAX_SPEC_SIZE_BYTES = 5 * 1024 * 1024; // 5MB limit
const MAX_REF_DEPTH = 15;

export interface ParsedOpenApiDocument {
  raw: Record<string, unknown>;
  openapiVersion: string;
  title: string;
  version: string;
  description?: string;
  paths: Record<string, Record<string, unknown>>;
  components?: Record<string, Record<string, unknown>>;
  servers?: { url: string; description?: string }[];
}

/**
 * Resolves a JSON pointer within an object (e.g. "#/components/schemas/Book").
 */
export function resolveJsonPointer(root: Record<string, unknown>, pointer: string): unknown {
  if (!pointer.startsWith("#/")) {
    throw new Error(`Invalid JSON pointer "${pointer}". Pointers must start with "#/".`);
  }

  const parts = pointer
    .slice(2)
    .split("/")
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));

  let current: unknown = root;
  for (const part of parts) {
    if (current === null || typeof current !== "object") {
      return undefined;
    }
    current = (current as Record<string, unknown>)[part];
  }

  return current;
}

/**
 * Recursively resolves internal $ref nodes within a schema or object.
 * Rejects external references and prevents circular recursion loops.
 */
export function resolveRefsDeep(
  target: unknown,
  rootDoc: Record<string, unknown>,
  activeRefs: Set<string> = new Set(),
  depth = 0
): unknown {
  if (depth > MAX_REF_DEPTH) {
    return { type: "object", description: "Max schema recursion depth reached", $recursionLimit: true };
  }

  if (target === null || typeof target !== "object") {
    return target;
  }

  if (Array.isArray(target)) {
    return target.map((item) => resolveRefsDeep(item, rootDoc, activeRefs, depth + 1));
  }

  const obj = target as Record<string, unknown>;

  // Check if object is a $ref
  if (typeof obj["$ref"] === "string") {
    const ref = obj["$ref"].trim();

    // 1. Security Check: Reject external references
    if (/^(https?:|file:|ftp:|\/\/|\.\.|\.\/)/i.test(ref) || !ref.startsWith("#/")) {
      throw new Error(`Security Violation: External $ref reference "${ref}" is rejected. Only local document references (#/...) are allowed.`);
    }

    // 2. Circular reference protection
    if (activeRefs.has(ref)) {
      return {
        type: "object",
        description: `Circular reference detected to ${ref}`,
        $circular: true,
      };
    }

    const resolved = resolveJsonPointer(rootDoc, ref);
    if (resolved === undefined) {
      throw new Error(`Reference resolution error: Unable to resolve "${ref}" in document.`);
    }

    // Clone ref set to track path down this specific branch
    const nextActiveRefs = new Set(activeRefs);
    nextActiveRefs.add(ref);

    // Merge siblings (e.g. in OpenAPI 3.1, description can override a $ref)
    const resolvedDeep = resolveRefsDeep(resolved, rootDoc, nextActiveRefs, depth + 1);
    if (typeof resolvedDeep === "object" && resolvedDeep !== null && !Array.isArray(resolvedDeep)) {
      const rest = { ...obj };
      delete rest["$ref"];
      return { ...(resolvedDeep as Record<string, unknown>), ...rest };
    }

    return resolvedDeep;
  }

  // Traverse nested properties
  const result: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(obj)) {
    result[key] = resolveRefsDeep(val, rootDoc, activeRefs, depth + 1);
  }

  // Normalize OpenAPI 3.0 nullable to JSON Schema compatible type array
  if (result["nullable"] === true && typeof result["type"] === "string") {
    result["type"] = [result["type"], "null"];
    delete result["nullable"];
  }

  return result;
}

/**
 * Parses and validates an OpenAPI document string (JSON or YAML).
 */
export function parseOpenApiDocument(rawContent: string): ParsedOpenApiDocument {
  if (!rawContent || typeof rawContent !== "string") {
    throw new Error("OpenAPI specification must be a non-empty string.");
  }

  const byteLength = Buffer.byteLength(rawContent, "utf8");
  if (byteLength > MAX_SPEC_SIZE_BYTES) {
    throw new Error(`Specification exceeds maximum permitted size of 5MB (${byteLength} bytes).`);
  }

  let parsed: unknown;

  // Try JSON first, fallback to YAML
  const trimmed = rawContent.trim();
  if (trimmed.startsWith("{")) {
    try {
      parsed = JSON.parse(rawContent);
    } catch (jsonErr) {
      // Fallback to YAML in case JSON parsing had subtle syntax issues
      try {
        parsed = YAML.parse(rawContent);
      } catch {
        throw new Error(`Failed to parse specification: Invalid JSON format (${(jsonErr as Error).message}).`);
      }
    }
  } else {
    try {
      parsed = YAML.parse(rawContent);
    } catch (yamlErr) {
      throw new Error(`Failed to parse specification: Invalid YAML format (${(yamlErr as Error).message}).`);
    }
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid OpenAPI specification: Root must be a valid JSON/YAML object.");
  }

  const doc = parsed as Record<string, unknown>;

  // Check version
  const openapiVersion = typeof doc["openapi"] === "string" ? doc["openapi"].trim() : "";
  if (!openapiVersion) {
    if (doc["swagger"]) {
      throw new Error(`Swagger 2.0 is not supported. Please upgrade specification to OpenAPI 3.0.x or 3.1.x.`);
    }
    throw new Error("Missing 'openapi' version field in specification.");
  }

  if (!/^3\.[01]\.\d+/i.test(openapiVersion)) {
    throw new Error(`Unsupported OpenAPI version "${openapiVersion}". Only OpenAPI 3.0.x and 3.1.x are supported.`);
  }

  // Validate info
  if (!doc["info"] || typeof doc["info"] !== "object") {
    throw new Error("Missing or invalid 'info' object in specification.");
  }
  const info = doc["info"] as Record<string, unknown>;
  const title = typeof info["title"] === "string" ? info["title"] : "Untitled API";
  const version = typeof info["version"] === "string" ? info["version"] : "1.0.0";
  const description = typeof info["description"] === "string" ? info["description"] : undefined;

  // Validate paths
  if (!doc["paths"] || typeof doc["paths"] !== "object") {
    throw new Error("Missing or invalid 'paths' object in specification.");
  }
  const paths = doc["paths"] as Record<string, Record<string, unknown>>;

  // Resolve all internal references safely across the document
  const resolvedPaths = resolveRefsDeep(paths, doc) as Record<string, Record<string, unknown>>;
  const resolvedComponents = doc["components"]
    ? (resolveRefsDeep(doc["components"], doc) as Record<string, Record<string, unknown>>)
    : undefined;

  // Extract servers
  let servers: { url: string; description?: string }[] | undefined = undefined;
  if (Array.isArray(doc["servers"])) {
    servers = doc["servers"]
      .filter((s) => s && typeof s === "object" && typeof (s as Record<string, unknown>)["url"] === "string")
      .map((s) => {
        const sObj = s as Record<string, unknown>;
        return {
          url: String(sObj["url"]),
          description: typeof sObj["description"] === "string" ? sObj["description"] : undefined,
        };
      });
  }

  return {
    raw: doc,
    openapiVersion,
    title,
    version,
    description,
    paths: resolvedPaths,
    components: resolvedComponents,
    servers,
  };
}
