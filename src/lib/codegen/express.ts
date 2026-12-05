/**
 * Deterministic Express.js project generator.
 * Takes a validated ApiDefinition and returns a map of filename → file content.
 * No AI is involved — every file is template-generated from the validated schema.
 */

import type { ApiDefinition } from "@/lib/ai/provider";

export type GeneratedFile = {
  path: string;   // relative path inside the ZIP, e.g. "src/routes/students.js"
  content: string;
};

// ── helpers ───────────────────────────────────────────────────────────────────

function cap(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function singular(name: string): string {
  if (name.endsWith("ies")) return name.slice(0, -3) + "y";
  if (name.endsWith("s") && !name.endsWith("ss")) return name.slice(0, -1);
  return name;
}

function safeIdentifier(name: string): string {
  // Convert to camelCase-safe identifier
  return name.replace(/[^a-zA-Z0-9_]/g, "_");
}

// ── field validation code ─────────────────────────────────────────────────────

function buildValidationBlock(
  resource: ApiDefinition["resources"][number],
  includeId: boolean
): string {
  const lines: string[] = [
    "  const errors = [];",
  ];

  for (const field of resource.fields) {
    if (field.name === "id" && !includeId) continue;

    const v = safeIdentifier(field.name);

    if (field.required) {
      lines.push(
        `  if (body.${v} === undefined || body.${v} === null) errors.push("'${field.name}' is required.");`
      );
    }

    switch (field.type) {
      case "string":
        lines.push(
          `  if (body.${v} !== undefined && typeof body.${v} !== "string") errors.push("'${field.name}' must be a string.");`
        );
        break;
      case "integer":
        lines.push(
          `  if (body.${v} !== undefined && (!Number.isInteger(body.${v}))) errors.push("'${field.name}' must be an integer.");`
        );
        break;
      case "number":
        lines.push(
          `  if (body.${v} !== undefined && typeof body.${v} !== "number") errors.push("'${field.name}' must be a number.");`
        );
        break;
      case "boolean":
        lines.push(
          `  if (body.${v} !== undefined && typeof body.${v} !== "boolean") errors.push("'${field.name}' must be a boolean.");`
        );
        break;
    }
  }

  lines.push(`  if (errors.length > 0) return res.status(400).json({ error: errors.join(" ") });`);
  return lines.join("\n");
}

// ── route file for a single resource ─────────────────────────────────────────

function buildRouteFile(
  resource: ApiDefinition["resources"][number]
): string {
  const rName = safeIdentifier(resource.name.toLowerCase());
  const SingName = cap(singular(rName));
  const ops = new Set(resource.operations);

  // Build the in-memory store initialiser with one sample record
  const sampleFields: string[] = [];
  for (const field of resource.fields) {
    if (field.name === "id") {
      sampleFields.push(`    id: "1"`);
      continue;
    }
    switch (field.type) {
      case "string":
        sampleFields.push(`    ${field.name}: "sample_${field.name}"`);
        break;
      case "integer":
        sampleFields.push(`    ${field.name}: 1`);
        break;
      case "number":
        sampleFields.push(`    ${field.name}: 1.0`);
        break;
      case "boolean":
        sampleFields.push(`    ${field.name}: false`);
        break;
    }
  }

  // Build field-assignment string for create/update
  const bodyFields = resource.fields
    .filter((f) => f.name !== "id")
    .map((f) => `      ${safeIdentifier(f.name)}: body.${safeIdentifier(f.name)}`)
    .join(",\n");

  const lines: string[] = [
    `"use strict";`,
    ``,
    `const express = require("express");`,
    `const { randomUUID } = require("crypto");`,
    ``,
    `const router = express.Router();`,
    ``,
    `// In-memory store. Data resets when the server restarts.`,
    `let store = [`,
    `  {`,
    sampleFields.join(",\n"),
    `  },`,
    `];`,
    ``,
  ];

  // LIST
  if (ops.has("list")) {
    lines.push(
      `// GET /${rName} — list all`,
      `router.get("/", (req, res) => {`,
      `  res.json(store);`,
      `});`,
      ``
    );
  }

  // CREATE
  if (ops.has("create")) {
    lines.push(
      `// POST /${rName} — create`,
      `router.post("/", (req, res) => {`,
      `  const body = req.body;`,
      buildValidationBlock(resource, false),
      `  const item = {`,
      `      id: randomUUID(),`,
      bodyFields + ",",
      `  };`,
      `  store.push(item);`,
      `  res.status(201).json(item);`,
      `});`,
      ``
    );
  }

  // READ
  if (ops.has("read")) {
    lines.push(
      `// GET /${rName}/:id — get by id`,
      `router.get("/:id", (req, res) => {`,
      `  const item = store.find((i) => i.id === req.params.id);`,
      `  if (!item) return res.status(404).json({ error: "${SingName} not found." });`,
      `  res.json(item);`,
      `});`,
      ``
    );
  }

  // UPDATE
  if (ops.has("update")) {
    lines.push(
      `// PUT /${rName}/:id — update`,
      `router.put("/:id", (req, res) => {`,
      `  const idx = store.findIndex((i) => i.id === req.params.id);`,
      `  if (idx === -1) return res.status(404).json({ error: "${SingName} not found." });`,
      `  const body = req.body;`,
      buildValidationBlock(resource, false),
      `  store[idx] = {`,
      `      ...store[idx],`,
      bodyFields + ",",
      `  };`,
      `  res.json(store[idx]);`,
      `});`,
      ``
    );
  }

  // DELETE
  if (ops.has("delete")) {
    lines.push(
      `// DELETE /${rName}/:id — delete`,
      `router.delete("/:id", (req, res) => {`,
      `  const idx = store.findIndex((i) => i.id === req.params.id);`,
      `  if (idx === -1) return res.status(404).json({ error: "${SingName} not found." });`,
      `  store.splice(idx, 1);`,
      `  res.status(204).send();`,
      `});`,
      ``
    );
  }

  lines.push(`module.exports = router;`);
  return lines.join("\n");
}

// ── app entry point ───────────────────────────────────────────────────────────

function buildAppFile(def: ApiDefinition): string {
  const routeImports = def.resources
    .map((r) => {
      const rName = safeIdentifier(r.name.toLowerCase());
      return `const ${rName}Router = require("./routes/${rName}");`;
    })
    .join("\n");

  const routeMounts = def.resources
    .map((r) => {
      const rName = safeIdentifier(r.name.toLowerCase());
      return `app.use("/${rName}", ${rName}Router);`;
    })
    .join("\n");

  return `"use strict";

const express = require("express");
const cors = require("cors");

${routeImports}

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(cors());
app.use(express.json());

// Health check
app.get("/health", (req, res) => {
  res.json({ status: "ok", api: ${JSON.stringify(def.name)} });
});

// Routes
${routeMounts}

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: "Route not found." });
});

// Error handler
app.use((err, req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error." });
});

app.listen(PORT, () => {
  console.log(\`${def.name} running on http://localhost:\${PORT}\`);
  console.log("Available routes:");
${def.resources.map((r) => {
  const rName = safeIdentifier(r.name.toLowerCase());
  return `  console.log("  http://localhost:" + PORT + "/${rName}");`;
}).join("\n")}
});
`;
}

// ── package.json ──────────────────────────────────────────────────────────────

function buildPackageJson(def: ApiDefinition): string {
  const slug = def.name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");

  return JSON.stringify(
    {
      name: slug || "generated-api",
      version: "1.0.0",
      description: def.description || def.name,
      main: "src/app.js",
      scripts: {
        start: "node src/app.js",
        dev: "node --watch src/app.js",
      },
      dependencies: {
        cors: "^2.8.5",
        express: "^4.18.2",
      },
    },
    null,
    2
  );
}

// ── README ────────────────────────────────────────────────────────────────────

function buildReadme(def: ApiDefinition): string {
  const resourceDocs = def.resources
    .map((r) => {
      const rName = safeIdentifier(r.name.toLowerCase());
      const ops = new Set(r.operations);
      const lines: string[] = [`### \`/${rName}\``];

      if (ops.has("list"))
        lines.push(`- **GET** \`/${rName}\` — List all`);
      if (ops.has("create"))
        lines.push(`- **POST** \`/${rName}\` — Create new`);
      if (ops.has("read"))
        lines.push(`- **GET** \`/${rName}/:id\` — Get by ID`);
      if (ops.has("update"))
        lines.push(`- **PUT** \`/${rName}/:id\` — Update by ID`);
      if (ops.has("delete"))
        lines.push(`- **DELETE** \`/${rName}/:id\` — Delete by ID`);

      lines.push(`\n**Fields:**`);
      for (const field of r.fields) {
        lines.push(`- \`${field.name}\` (${field.type})${field.required ? " — required" : " — optional"}`);
      }

      return lines.join("\n");
    })
    .join("\n\n");

  return `# ${def.name}

${def.description || ""}

> **Note:** This API uses an **in-memory data store**. All data is reset when the server restarts.
> To persist data, replace the in-memory arrays in \`src/routes/*.js\` with a real database.

## Requirements

- Node.js 18 or later
- npm

## Quick start

\`\`\`bash
npm install
npm start
\`\`\`

The API will be available at **http://localhost:3001**

## Health check

\`\`\`
GET http://localhost:3001/health
\`\`\`

## Endpoints

${resourceDocs}

## Example requests

\`\`\`bash
# List all items
curl http://localhost:3001/${safeIdentifier(def.resources[0]?.name.toLowerCase() ?? "items")}

# Create a new item
curl -X POST http://localhost:3001/${safeIdentifier(def.resources[0]?.name.toLowerCase() ?? "items")} \\
  -H "Content-Type: application/json" \\
  -d '${buildExampleBody(def.resources[0])}'

# Get by ID
curl http://localhost:3001/${safeIdentifier(def.resources[0]?.name.toLowerCase() ?? "items")}/1

# Update by ID
curl -X PUT http://localhost:3001/${safeIdentifier(def.resources[0]?.name.toLowerCase() ?? "items")}/1 \\
  -H "Content-Type: application/json" \\
  -d '${buildExampleBody(def.resources[0])}'

# Delete by ID
curl -X DELETE http://localhost:3001/${safeIdentifier(def.resources[0]?.name.toLowerCase() ?? "items")}/1
\`\`\`

## OpenAPI Specification

See \`openapi.json\` for the full API specification.

---
*Generated by Spec to Code AI*
`;
}

function buildExampleBody(
  resource: ApiDefinition["resources"][number] | undefined
): string {
  if (!resource) return "{}";
  const obj: Record<string, unknown> = {};
  for (const field of resource.fields) {
    if (field.name === "id") continue;
    switch (field.type) {
      case "string":
        obj[field.name] = `example_${field.name}`;
        break;
      case "integer":
        obj[field.name] = 1;
        break;
      case "number":
        obj[field.name] = 1.0;
        break;
      case "boolean":
        obj[field.name] = false;
        break;
    }
  }
  return JSON.stringify(obj);
}

// ── main entry ────────────────────────────────────────────────────────────────

export function generateExpressProject(
  def: ApiDefinition,
  openApiSpec: unknown
): GeneratedFile[] {
  const files: GeneratedFile[] = [];

  files.push({
    path: "package.json",
    content: buildPackageJson(def),
  });

  files.push({
    path: "src/app.js",
    content: buildAppFile(def),
  });

  for (const resource of def.resources) {
    const rName = safeIdentifier(resource.name.toLowerCase());
    files.push({
      path: `src/routes/${rName}.js`,
      content: buildRouteFile(resource),
    });
  }

  files.push({
    path: "openapi.json",
    content: JSON.stringify(openApiSpec, null, 2),
  });

  files.push({
    path: "README.md",
    content: buildReadme(def),
  });

  return files;
}
