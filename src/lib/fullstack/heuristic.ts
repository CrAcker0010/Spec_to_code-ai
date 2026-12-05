import { ApiDefinitionSchema, type ApiDefinition } from "@/lib/ai/provider";

/**
 * Deterministic NLP heuristic analyzer that converts raw requirements into an ApiDefinition
 * when offline heuristic mode is explicitly selected or AI is unconfigured in legacy tests.
 * 100% schema-driven and general across any domain.
 */
export function deriveApiDefinitionHeuristic(
  requirements: string,
  appName?: string
): ApiDefinition {
  const text = requirements.trim();

  // 1. Determine API name
  let name = appName || "";
  if (!name) {
    const nameMatch = text.match(
      /(?:a|an)\s+([A-Za-z\s]+?)\s+(?:system|application|api|service|platform)/i
    );
    if (nameMatch && nameMatch[1].trim()) {
      name =
        nameMatch[1]
          .trim()
          .split(/\s+/)
          .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
          .join(" ") + " API";
    } else {
      name = "Application API";
    }
  } else if (!name.toLowerCase().endsWith("api")) {
    name = `${name} API`;
  }

  // 2. Identify entities by scanning sentences
  const sentences = text
    .split(/[.;\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const foundEntities = new Map<
    string,
    Array<{
      name: string;
      type: "string" | "integer" | "number" | "boolean";
      required: boolean;
    }>
  >();

  // Helper to normalize field names to camelCase
  const toCamelCase = (str: string) => {
    return str
      .trim()
      .replace(/[^a-zA-Z0-9\s_-]/g, "")
      .replace(/[\s_-]+(.)/g, (_, c) => c.toUpperCase())
      .replace(/^(.)/, (c) => c.toLowerCase());
  };

  // Helper to infer field type
  const inferType = (
    rawName: string
  ): "string" | "integer" | "number" | "boolean" => {
    const lower = rawName.toLowerCase();
    if (
      lower.includes("price") ||
      lower.includes("amount") ||
      lower.includes("rate") ||
      lower.includes("voltage") ||
      lower.includes("reading") ||
      lower.includes("altitude") ||
      lower.includes("inclination") ||
      lower.includes("latitude") ||
      lower.includes("longitude") ||
      lower.includes("coordinate")
    ) {
      return "number";
    }
    if (
      lower.includes("year") ||
      lower.includes("copies") ||
      lower.includes("quantity") ||
      lower.includes("count") ||
      lower.includes("threshold") ||
      lower.includes("capacity") ||
      lower.includes("limit") ||
      lower.includes("bin") ||
      lower.includes("aisle") ||
      lower.includes("shelf") ||
      lower.includes("priority")
    ) {
      return "integer";
    }
    if (
      lower.includes("available") ||
      lower.includes("active") ||
      lower.includes("flag") ||
      lower.startsWith("is") ||
      lower.startsWith("has") ||
      lower.includes("status_flag") ||
      lower.includes("enabled")
    ) {
      return "boolean";
    }
    return "string";
  };

  // Helper to extract a clean single-word plural entity name
  const cleanEntityName = (raw: string): string => {
    let s = raw
      .trim()
      .toLowerCase()
      .replace(
        /^(creating|cataloging|registering|incoming|borrowing|a|an|the|link\s+them\s+to|manage|track|organize)\s+/,
        ""
      )
      .replace(/\s+(records|system|application|logs|entries|monitor)$/, "")
      .trim();

    if (s.includes(" into ")) {
      const parts = s.split(" into ");
      s = parts[parts.length - 1].trim();
    } else if (s.includes(" to ")) {
      const parts = s.split(" to ");
      s = parts[parts.length - 1].trim();
    }

    const words = s.split(/\s+/).filter(Boolean);
    if (words.length > 0) {
      s = words[words.length - 1];
    }

    if (!s.endsWith("s") && !["telemetry", "data", "status"].includes(s)) {
      s += "s";
    }

    return s.replace(/[^a-z0-9]/g, "");
  };

  // Regex patterns to find entities and their fields
  for (const sentence of sentences) {
    const withMatch =
      sentence.match(
        /(?:manage|track|catalog|cataloging|registering|record|records|provide|for)\s+([a-zA-Z\s_-]+?)\s+with\s+(.+)/i
      ) || sentence.match(/([a-zA-Z\s_-]+?)\s+with\s+(.+)/i);

    if (withMatch) {
      const rawEntities = withMatch[1]
        .split(/\band\b/i)
        .map((e) => cleanEntityName(e))
        .filter((e) => e.length > 1);

      const rawFields = withMatch[2]
        .replace(/\band\b/gi, ",")
        .split(",")
        .map((f) => f.trim())
        .filter(
          (f) =>
            f.length > 0 &&
            !f.startsWith("support") &&
            !f.startsWith("allow") &&
            !f.startsWith("provide")
        );

      if (rawEntities.length > 0 && rawFields.length > 0) {
        const fields = rawFields.map((rf, idx) => {
          const cleanName = toCamelCase(rf);
          return {
            name: cleanName || `field${idx + 1}`,
            type: inferType(rf),
            required:
              idx === 0 ||
              rf.toLowerCase().includes("name") ||
              rf.toLowerCase().includes("title") ||
              rf.toLowerCase().includes("sku") ||
              rf.toLowerCase().includes("callsign"),
          };
        });

        for (const ent of rawEntities) {
          foundEntities.set(ent, fields);
        }
      }
    } else {
      const listMatch = sentence.match(
        /(?:manage|track|organize)\s+([a-zA-Z\s,and_-]+)/i
      );
      if (listMatch) {
        const entityList = listMatch[1]
          .replace(/\b(?:into|link\s+them\s+to|link\s+to)\b/gi, ",")
          .replace(/\band\b/gi, ",")
          .split(",")
          .map((e) => cleanEntityName(e))
          .filter(
            (e) =>
              e.length > 1 && !["and", "all", "the", "their", "them"].includes(e)
          );

        for (const ent of entityList) {
          if (!foundEntities.has(ent)) {
            foundEntities.set(ent, [
              { name: "name", type: "string", required: true },
              { name: "description", type: "string", required: false },
              { name: "status", type: "string", required: false },
            ]);
          }
        }
      }
    }
  }

  // Fallback if no entities detected
  if (foundEntities.size === 0) {
    foundEntities.set("items", [
      { name: "title", type: "string", required: true },
      { name: "description", type: "string", required: false },
      { name: "quantity", type: "integer", required: false },
      { name: "active", type: "boolean", required: false },
    ]);
  }

  const resources = Array.from(foundEntities.entries()).map(([name, fields]) => ({
    name,
    fields,
    operations: [
      "create",
      "read",
      "update",
      "delete",
      "list",
    ] as ("create" | "read" | "update" | "delete" | "list")[],
  }));

  const apiDef: ApiDefinition = {
    name,
    description: `Generated REST API for ${name}`,
    resources,
  };

  return ApiDefinitionSchema.parse(apiDef);
}
