import { z } from "zod";
import { sharedAIService } from "./shared-service";
import type { ApiDefinition } from "./provider";
import type {
  AIProviderConfig,
  AIStageMetadata,
  FrontendPlan,
} from "./types";
import { FrontendPlanSchema } from "./types";

const COMPACT_FRONTEND_SYSTEM_PROMPT = `You are a frontend requirements architect.
Given an API definition, return a compact JSON object specifying frontend pages and navigation:

{
  "appName": "App Name",
  "tagline": "Brief tagline",
  "pages": [
    {
      "title": "Dashboard",
      "route": "/",
      "type": "dashboard",
      "icon": "LayoutDashboard",
      "description": "Overview metrics"
    },
    {
      "title": "Resource Name",
      "route": "/resource",
      "type": "list",
      "entityName": "resource",
      "icon": "Database",
      "description": "Catalog view"
    }
  ],
  "dashboardMetrics": ["Total Items", "Active Records"]
}

Rules:
- Output JSON ONLY without Markdown or prose.
- Page types must be: "dashboard", "list", "detail", "create", "edit", or "custom".
- Include a dashboard page and list pages for all backend resources.
`;

export async function planFrontendWithAI(
  requirements: string,
  apiDef: ApiDefinition,
  config: AIProviderConfig,
  appName?: string
): Promise<{ plan: FrontendPlan; metadata: AIStageMetadata }> {
  const entitySummary = apiDef.resources
    .map((r) => `- Resource "${r.name}": operations [${r.operations.join(", ")}]`)
    .join("\n");

  const userPrompt = `Application: ${appName || apiDef.name}
Requirements: ${requirements.slice(0, 300)}
Resources:
${entitySummary}

Return the frontend JSON specification:`;

  const result = await sharedAIService.generateStructured(
    userPrompt,
    COMPACT_FRONTEND_SYSTEM_PROMPT,
    FrontendPlanSchema,
    config,
    2
  );

  result.metadata.stage = "frontend_architecture_planning";

  return {
    plan: result.data,
    metadata: result.metadata,
  };
}
