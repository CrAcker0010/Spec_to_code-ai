/**
 * Deterministic OpenAPI 3.1 specification generator.
 * Takes a validated ApiDefinition and produces a fully-formed OpenAPI object.
 * No AI is involved — the structure is built from the validated schema.
 */

import type { ApiDefinition } from "@/lib/ai/provider";

// ── types ────────────────────────────────────────────────────────────────────

type OASchema = {
  type: string;
  format?: string;
  description?: string;
  items?: OASchema;
  properties?: Record<string, OASchema>;
  required?: string[];
  example?: unknown;
};

type OAParameter = {
  name: string;
  in: "path" | "query" | "header";
  required: boolean;
  schema: OASchema;
  description?: string;
};

type OARequestBody = {
  required: boolean;
  content: Record<string, { schema: { $ref: string } }>;
};

type OAResponse = {
  description: string;
  content?: Record<string, { schema: OASchema | { $ref: string } | { type: "array"; items: { $ref: string } } }>;
};

type OAOperation = {
  summary: string;
  operationId: string;
  tags: string[];
  parameters?: OAParameter[];
  requestBody?: OARequestBody;
  responses: Record<string, OAResponse>;
};

type OAPathItem = Partial<Record<"get" | "post" | "put" | "patch" | "delete", OAOperation>>;

export type OpenApiSpec = {
  openapi: "3.1.0";
  info: {
    title: string;
    version: string;
    description: string;
  };
  paths: Record<string, OAPathItem>;
  components: {
    schemas: Record<string, OASchema>;
  };
};

// ── helpers ───────────────────────────────────────────────────────────────────

/**
 * Convert our field type to an OpenAPI schema fragment.
 */
function fieldTypeToSchema(type: "string" | "integer" | "number" | "boolean"): OASchema {
  switch (type) {
    case "string":
      return { type: "string" };
    case "integer":
      return { type: "integer", format: "int64" };
    case "number":
      return { type: "number", format: "float" };
    case "boolean":
      return { type: "boolean" };
  }
}

/**
 * Capitalise the first letter only.
 */
function cap(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/**
 * Singular form used for schema component names.
 * Very simple: strips trailing 's'. Enough for generated resource names.
 */
function singular(name: string): string {
  if (name.endsWith("ies")) return name.slice(0, -3) + "y";
  if (name.endsWith("s") && !name.endsWith("ss")) return name.slice(0, -1);
  return name;
}

// ── main generator ────────────────────────────────────────────────────────────

export function generateOpenApiSpec(def: ApiDefinition): OpenApiSpec {
  const paths: Record<string, OAPathItem> = {};
  const schemas: Record<string, OASchema> = {};

  for (const resource of def.resources) {
    const resourceName = resource.name.toLowerCase().replace(/\s+/g, "_");
    const schemaName = cap(singular(resourceName));

    // ── component schema ────────────────────────────────────────────────────

    const requiredFields = resource.fields
      .filter((f) => f.required)
      .map((f) => f.name);

    const properties: Record<string, OASchema> = {};
    for (const field of resource.fields) {
      properties[field.name] = fieldTypeToSchema(field.type);
    }

    schemas[schemaName] = {
      type: "object",
      properties,
      ...(requiredFields.length > 0 ? { required: requiredFields } : {}),
    };

    // The "Create" body schema omits the identity/id field (server assigns it).
    const createProperties: Record<string, OASchema> = {};
    const createRequired: string[] = [];
    for (const field of resource.fields) {
      const isId =
        field.name === "id" ||
        (field as any).isIdentity === true ||
        field.name.toLowerCase() === `${singular(resourceName).toLowerCase()}id` ||
        field.name.toLowerCase() === `${resourceName.toLowerCase()}id`;
      if (isId) continue;
      createProperties[field.name] = fieldTypeToSchema(field.type);
      if (field.required) createRequired.push(field.name);
    }
    const createSchemaName = `${schemaName}Input`;
    schemas[createSchemaName] = {
      type: "object",
      properties: createProperties,
      ...(createRequired.length > 0 ? { required: createRequired } : {}),
    };

    const ops = new Set(resource.operations);
    const basePath = `/${resourceName}`;
    const itemPath = `/${resourceName}/{id}`;

    // ── collection endpoint (/resource) ───────────────────────────────────

    const collectionItem: OAPathItem = {};

    if (ops.has("list")) {
      collectionItem.get = {
        summary: `List all ${resourceName}`,
        operationId: `list${cap(resourceName)}`,
        tags: [schemaName],
        responses: {
          "200": {
            description: `A list of ${resourceName}`,
            content: {
              "application/json": {
                schema: {
                  type: "array",
                  items: { $ref: `#/components/schemas/${schemaName}` },
                },
              },
            },
          },
        },
      };
    }

    if (ops.has("create")) {
      collectionItem.post = {
        summary: `Create a new ${singular(resourceName)}`,
        operationId: `create${cap(singular(resourceName))}`,
        tags: [schemaName],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { $ref: `#/components/schemas/${createSchemaName}` },
            },
          },
        },
        responses: {
          "201": {
            description: `The created ${singular(resourceName)}`,
            content: {
              "application/json": {
                schema: { $ref: `#/components/schemas/${schemaName}` },
              },
            },
          },
          "400": {
            description: "Validation error",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string" },
                  },
                },
              },
            },
          },
        },
      };
    }

    if (Object.keys(collectionItem).length > 0) {
      paths[basePath] = collectionItem;
    }

    // ── item endpoint (/resource/{id}) ────────────────────────────────────

    const idParam: OAParameter = {
      name: "id",
      in: "path",
      required: true,
      schema: { type: "string" },
      description: `The ID of the ${singular(resourceName)}`,
    };

    const itemItem: OAPathItem = {};

    if (ops.has("read")) {
      itemItem.get = {
        summary: `Get a ${singular(resourceName)} by ID`,
        operationId: `get${cap(singular(resourceName))}ById`,
        tags: [schemaName],
        parameters: [idParam],
        responses: {
          "200": {
            description: `The requested ${singular(resourceName)}`,
            content: {
              "application/json": {
                schema: { $ref: `#/components/schemas/${schemaName}` },
              },
            },
          },
          "404": {
            description: `${cap(singular(resourceName))} not found`,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { error: { type: "string" } },
                },
              },
            },
          },
        },
      };
    }

    if (ops.has("update")) {
      itemItem.put = {
        summary: `Update a ${singular(resourceName)} by ID`,
        operationId: `update${cap(singular(resourceName))}ById`,
        tags: [schemaName],
        parameters: [idParam],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { $ref: `#/components/schemas/${createSchemaName}` },
            },
          },
        },
        responses: {
          "200": {
            description: `The updated ${singular(resourceName)}`,
            content: {
              "application/json": {
                schema: { $ref: `#/components/schemas/${schemaName}` },
              },
            },
          },
          "400": {
            description: "Validation error",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { error: { type: "string" } },
                },
              },
            },
          },
          "404": {
            description: `${cap(singular(resourceName))} not found`,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { error: { type: "string" } },
                },
              },
            },
          },
        },
      };
    }

    if (ops.has("delete")) {
      itemItem.delete = {
        summary: `Delete a ${singular(resourceName)} by ID`,
        operationId: `delete${cap(singular(resourceName))}ById`,
        tags: [schemaName],
        parameters: [idParam],
        responses: {
          "204": {
            description: `${cap(singular(resourceName))} deleted`,
          },
          "404": {
            description: `${cap(singular(resourceName))} not found`,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { error: { type: "string" } },
                },
              },
            },
          },
        },
      };
    }

    if (Object.keys(itemItem).length > 0) {
      paths[itemPath] = itemItem;
    }
  }

  return {
    openapi: "3.1.0",
    info: {
      title: def.name,
      version: "1.0.0",
      description: def.description || `Generated API for ${def.name}`,
    },
    paths,
    components: { schemas },
  };
}
