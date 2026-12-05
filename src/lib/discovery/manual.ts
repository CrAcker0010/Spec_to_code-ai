/**
 * API Forge — Manual Endpoint Configuration Engine (Mode C)
 *
 * For APIs without published OpenAPI specifications:
 * - Allows users to manually configure endpoints, methods, parameters, and bodies
 * - Clearly labels operations as "manually-configured" (never claimed as auto-discovered)
 * - Generates a synthetic OpenAPI 3.1 document to enable seamless contract validation
 * - Converts to normalized ApiInventory structure
 */

import type { HttpMethod } from "../tester/types";
import type {
  DiscoveredOperation,
  DiscoveredParameter,
  DiscoveredRequestBody,
  DiscoveredResponse,
} from "../contract/types";
import type {
  ManualEndpointDefinition,
  ApiInventory,
  ApiInventoryItem,
  AuthSchemeType,
} from "./types";

/**
 * Builds an ApiInventory and synthetic OpenAPI 3.1 spec from manually defined endpoints.
 */
export function buildInventoryFromManualEndpoints(
  apiTitle: string,
  endpoints: ManualEndpointDefinition[],
  apiVersion = "1.0.0"
): { inventory: ApiInventory; syntheticSpec: string } {
  const operations: ApiInventoryItem[] = [];
  const openApiPaths: Record<string, Record<string, unknown>> = {};
  const pathsSet = new Set<string>();

  for (const ep of endpoints) {
    const normPath = ep.path.startsWith("/") ? ep.path : `/${ep.path}`;
    pathsSet.add(normPath);

    const operationId = ep.id || `${ep.method.toLowerCase()}_${normPath.replace(/[^a-zA-Z0-9]/g, "_")}`;
    const upperMethod = ep.method.toUpperCase() as HttpMethod;

    // Convert parameters
    const parameters: DiscoveredParameter[] = ep.parameters.map((p) => {
      const pSchema: Record<string, unknown> = {
        type: p.type || "string",
      };
      return {
        name: p.name,
        in: p.in,
        required: p.required || p.in === "path",
        description: p.description,
        schema: pSchema,
        example: p.example,
      };
    });

    // Convert requestBody
    let requestBody: DiscoveredRequestBody | undefined = undefined;
    if (ep.requestBody && ["POST", "PUT", "PATCH"].includes(upperMethod)) {
      const rbSchema = ep.requestBody.schema || {
        type: "object",
        description: "Request payload",
      };
      requestBody = {
        required: ep.requestBody.required !== false,
        contentTypes: [ep.requestBody.contentType || "application/json"],
        schema: rbSchema,
        sampleBody: ep.requestBody.sampleBody,
      };
    }

    // Convert responses
    const expectedStatusStr = String(ep.expectedStatus || 200);
    const responses: Record<string, DiscoveredResponse> = {
      [expectedStatusStr]: {
        statusCode: expectedStatusStr,
        description: "Documented expected response",
        contentTypes: ["application/json"],
        schema: ep.expectedResponseSchema || { type: "object" },
      },
    };

    const isReadOnly = upperMethod === "GET";
    const isDestructive = upperMethod === "DELETE";
    const requiresStateChange = ["POST", "PUT", "PATCH", "DELETE"].includes(upperMethod);

    const authType: AuthSchemeType = ep.authRequired
      ? ep.authType || "bearer"
      : "none";

    const security = ep.authRequired
      ? [{ [authType === "apiKey" ? "ApiKeyAuth" : "BearerAuth"]: [] }]
      : undefined;

    const opItem: ApiInventoryItem = {
      operationId,
      method: upperMethod,
      path: normPath,
      summary: ep.summary || `${upperMethod} ${normPath} (Manually Configured)`,
      description: ep.description || "Manually configured endpoint definition.",
      tags: ep.tags || ["Manual Endpoints"],
      parameters,
      requestBody,
      responses,
      security,
      isReadOnly,
      isDestructive,
      requiresStateChange,
      deprecated: false,
      source: "manual",
      isManual: true,
      authType,
      authSchemeNames: security ? [authType === "apiKey" ? "ApiKeyAuth" : "BearerAuth"] : undefined,
    };

    operations.push(opItem);

    // Build synthetic OpenAPI path item
    if (!openApiPaths[normPath]) {
      openApiPaths[normPath] = {};
    }

    openApiPaths[normPath][ep.method.toLowerCase()] = {
      operationId,
      summary: opItem.summary,
      description: opItem.description,
      tags: opItem.tags,
      parameters: parameters.map((p) => ({
        name: p.name,
        in: p.in,
        required: p.required,
        description: p.description,
        schema: p.schema,
      })),
      ...(requestBody
        ? {
            requestBody: {
              required: requestBody.required,
              content: {
                [requestBody.contentTypes[0]]: {
                  schema: requestBody.schema,
                },
              },
            },
          }
        : {}),
      responses: {
        [expectedStatusStr]: {
          description: responses[expectedStatusStr].description,
          content: {
            "application/json": {
              schema: responses[expectedStatusStr].schema,
            },
          },
        },
      },
      ...(security ? { security } : {}),
    };
  }

  const syntheticSpecObj = {
    openapi: "3.1.0",
    info: {
      title: `${apiTitle} (Manual Configuration)`,
      version: apiVersion,
      description: "Synthetic OpenAPI specification generated from manual endpoint definitions.",
    },
    paths: openApiPaths,
    components: {
      securitySchemes: {
        BearerAuth: {
          type: "http",
          scheme: "bearer",
          description: "Bearer authentication token",
        },
        ApiKeyAuth: {
          type: "apiKey",
          in: "header",
          name: "X-API-Key",
          description: "API Key Header",
        },
      },
    },
  };

  const syntheticSpec = JSON.stringify(syntheticSpecObj, null, 2);

  const inventory: ApiInventory = {
    title: apiTitle,
    version: apiVersion,
    description: "Manually configured endpoint inventory.",
    mode: "manual",
    discoveredAt: new Date().toISOString(),
    totalPaths: pathsSet.size,
    totalOperations: operations.length,
    operations,
  };

  return { inventory, syntheticSpec };
}
