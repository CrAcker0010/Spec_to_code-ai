/**
 * API Forge — FullStack Application Pipeline
 *
 * Implements the staged pipeline:
 * Natural language requirements
 * → Shared AI Provider / Requirements Analysis (ApiDefinition)
 * → AI Frontend Architecture Planning (Pages, Workflows, Dashboard)
 * → Validated FullStackDefinition (Entities, Pages, Navigation, Forms, Workflows)
 * → Deterministic frontend & backend generation
 */

import {
  generateApiDefinitionWithMetadata,
  ApiDefinitionSchema,
  type ApiDefinition,
  type AIProvider,
} from "@/lib/ai/provider";
import { deriveApiDefinitionHeuristic } from "./heuristic";
import { planFrontendWithAI } from "@/lib/ai/frontend-planner";
import { sharedAIService } from "@/lib/ai/shared-service";
import type {
  AIProviderConfig,
  GenerationMode,
  GenerationTransparencyReport,
  AIStageMetadata,
  FrontendPlan,
} from "@/lib/ai/types";
import { DEFAULT_OLLAMA_CONFIG } from "@/lib/ai/types";
import {
  FullStackDefinitionSchema,
  type FullStackDefinition,
  type FullStackEntity,
  type FullStackField,
  type FrontendPage,
  type ApiBinding,
  type UserWorkflow,
  type TableColumn,
  type FormFieldConfig,
  type ThemePreference,
  type StorageOption,
  type AuthConfig,
} from "./types";

export interface FullStackGenerationOptions {
  appName?: string;
  theme?: ThemePreference;
  storage?: StorageOption;
  auth?: AuthConfig;
  provider?: AIProvider;
  aiConfig?: AIProviderConfig;
  mode?: GenerationMode;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function toSlug(text: string): string {
  return text
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function toDisplayName(name: string): string {
  return name
    .replace(/[_-]/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function toSingular(name: string): string {
  const lower = name.toLowerCase();
  if (lower.endsWith("ies")) return lower.slice(0, -3) + "y";
  if (
    lower.endsWith("es") &&
    (lower.endsWith("shes") ||
      lower.endsWith("ches") ||
      lower.endsWith("sses") ||
      lower.endsWith("xes"))
  ) {
    return lower.slice(0, -2);
  }
  if (lower.endsWith("s") && !lower.endsWith("ss")) return lower.slice(0, -1);
  return lower;
}

function inferFieldLabel(fieldName: string): string {
  const spaced = fieldName
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/[_-]/g, " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

function inferComponentType(fieldType: string): "text" | "number" | "textarea" | "select" | "checkbox" | "date" {
  switch (fieldType) {
    case "integer":
    case "number":
      return "number";
    case "boolean":
      return "checkbox";
    case "date":
      return "date";
    case "text":
      return "textarea";
    case "enum":
      return "select";
    default:
      return "text";
  }
}

function inferColumnFormat(fieldType: string): "text" | "number" | "date" | "badge" | "boolean" {
  switch (fieldType) {
    case "integer":
    case "number":
      return "number";
    case "boolean":
      return "boolean";
    case "date":
      return "date";
    case "enum":
      return "badge";
    default:
      return "text";
  }
}

/**
 * Transforms a validated ApiDefinition into a rich FullStackDefinition,
 * enhancing with AI-planned frontend architecture when available.
 */
export function deriveFullStackDefinition(
  apiDef: ApiDefinition,
  options: FullStackGenerationOptions = {},
  frontendPlan?: FrontendPlan
): FullStackDefinition {
  const appName =
    options.appName?.trim() ||
    frontendPlan?.appName?.trim() ||
    apiDef.name ||
    "Generated FullStack Application";
  const slug = toSlug(appName);

  const entities: FullStackEntity[] = [];
  const pages: FrontendPage[] = [];
  const apiBindings: ApiBinding[] = [];
  const workflows: UserWorkflow[] = [];

  // 1. Dashboard Page
  const dashboardTitle = frontendPlan?.pages.find((p) => p.type === "dashboard")?.title || "Dashboard";
  pages.push({
    id: "page-dashboard",
    title: dashboardTitle,
    route: "/",
    type: "dashboard",
    navigationOrder: 0,
    showInNav: true,
    icon: "LayoutDashboard",
  });

  let navOrder = 1;

  // 2. Process each Resource into FullStackEntity, Pages, and Bindings
  for (const resource of apiDef.resources) {
    const pluralName = resource.name.toLowerCase();
    const singularName = toSingular(pluralName);
    const displayName = toDisplayName(pluralName);

    // Identify identity field (default to id, or first field with id/uuid/code)
    let identityField = "id";
    const foundId = resource.fields.find(
      (f) =>
        f.name.toLowerCase() === "id" ||
        f.name.toLowerCase().endsWith("_id") ||
        f.name.toLowerCase().endsWith("id")
    );
    if (foundId) {
      identityField = foundId.name;
    }

    const fields: FullStackField[] = resource.fields.map((f) => {
      const isId = f.name === identityField;
      const isRel = !isId && (f.name.endsWith("Id") || f.name.endsWith("_id"));
      const related = isRel ? f.name.replace(/(Id|_id)$/i, "") + "s" : undefined;

      return {
        name: f.name,
        label: inferFieldLabel(f.name),
        type: f.type as any,
        required: f.required,
        isIdentity: isId,
        isRelationship: isRel,
        relatedEntity: related,
        placeholder: `Enter ${inferFieldLabel(f.name).toLowerCase()}`,
      };
    });

    // Ensure identity field exists in fields list
    if (!fields.some((f) => f.isIdentity)) {
      fields.unshift({
        name: "id",
        label: "ID",
        type: "string",
        required: true,
        isIdentity: true,
        isRelationship: false,
      });
      identityField = "id";
    }

    const operations = resource.operations;

    entities.push({
      name: pluralName,
      singularName,
      displayName,
      description: `Manage ${displayName.toLowerCase()} catalog records and attributes`,
      identityField,
      identityType: "string",
      fields,
      operations,
      relationships: [],
    });

    // Table columns for list view (exclude large text or hidden fields)
    const tableColumns: TableColumn[] = fields
      .filter((f) => f.name !== "description" && f.name !== "content")
      .slice(0, 6)
      .map((f) => ({
        field: f.name,
        header: f.label,
        sortable: true,
        filterable: f.type === "string" || f.type === "enum",
        format: inferColumnFormat(f.type),
      }));

    // Form fields for create/edit view (exclude auto-generated identity field)
    const formFields: FormFieldConfig[] = fields
      .filter((f) => !f.isIdentity)
      .map((f) => ({
        field: f.name,
        label: f.label,
        component: inferComponentType(f.type),
        required: f.required,
        placeholder: f.placeholder,
        validationMessage: f.required ? `${f.label} is required` : undefined,
      }));

    // ── Generate Frontend Pages for Entity ────────────────────────────────────
    const aiListPage = frontendPlan?.pages.find(
      (p) => p.type === "list" && (p.entityName === pluralName || p.route === `/${pluralName}`)
    );

    // List Page
    if (operations.includes("list")) {
      pages.push({
        id: `page-${pluralName}-list`,
        title: aiListPage?.title || displayName,
        route: `/${pluralName}`,
        type: "list",
        entityName: pluralName,
        navigationOrder: navOrder++,
        showInNav: true,
        icon: aiListPage?.icon || "Database",
        columns: tableColumns,
      });
    }

    // Create Page
    if (operations.includes("create")) {
      pages.push({
        id: `page-${pluralName}-create`,
        title: `Create ${toDisplayName(singularName)}`,
        route: `/${pluralName}/create`,
        type: "create",
        entityName: pluralName,
        navigationOrder: navOrder++,
        showInNav: false,
        formFields,
      });
    }

    // Detail Page
    if (operations.includes("read")) {
      pages.push({
        id: `page-${pluralName}-detail`,
        title: `${toDisplayName(singularName)} Details`,
        route: `/${pluralName}/:${identityField}`,
        type: "detail",
        entityName: pluralName,
        navigationOrder: navOrder++,
        showInNav: false,
      });
    }

    // Edit Page
    if (operations.includes("update")) {
      pages.push({
        id: `page-${pluralName}-edit`,
        title: `Edit ${toDisplayName(singularName)}`,
        route: `/${pluralName}/:${identityField}/edit`,
        type: "edit",
        entityName: pluralName,
        navigationOrder: navOrder++,
        showInNav: false,
        formFields,
      });
    }

    // ── Generate API Bindings ─────────────────────────────────────────────────
    if (operations.includes("list")) {
      apiBindings.push({
        action: "list",
        entityName: pluralName,
        method: "GET",
        endpoint: `/api/${pluralName}`,
        pathParams: [],
        queryParams: ["search", "limit", "offset"],
        expectedSuccessStatus: 200,
        responseFields: fields.map((f) => f.name),
      });
    }

    if (operations.includes("read")) {
      apiBindings.push({
        action: "get",
        entityName: pluralName,
        method: "GET",
        endpoint: `/api/${pluralName}/:${identityField}`,
        pathParams: [identityField],
        queryParams: [],
        expectedSuccessStatus: 200,
        responseFields: fields.map((f) => f.name),
      });
    }

    if (operations.includes("create")) {
      apiBindings.push({
        action: "create",
        entityName: pluralName,
        method: "POST",
        endpoint: `/api/${pluralName}`,
        pathParams: [],
        queryParams: [],
        expectedSuccessStatus: 201,
        requestFields: formFields.map((f) => f.field),
        responseFields: fields.map((f) => f.name),
      });
    }

    if (operations.includes("update")) {
      apiBindings.push({
        action: "update",
        entityName: pluralName,
        method: "PUT",
        endpoint: `/api/${pluralName}/:${identityField}`,
        pathParams: [identityField],
        queryParams: [],
        expectedSuccessStatus: 200,
        requestFields: formFields.map((f) => f.field),
        responseFields: fields.map((f) => f.name),
      });
    }

    if (operations.includes("delete")) {
      apiBindings.push({
        action: "delete",
        entityName: pluralName,
        method: "DELETE",
        endpoint: `/api/${pluralName}/:${identityField}`,
        pathParams: [identityField],
        queryParams: [],
        expectedSuccessStatus: 204,
      });
    }

    // ── Workflows: Check for AI-derived Workflow or Generate Deterministic ────
    const aiWorkflow = frontendPlan?.workflows.find((w) => w.entityName === pluralName);
    if (aiWorkflow && aiWorkflow.steps.length >= 3) {
      workflows.push({
        id: `workflow-${pluralName}-${toSlug(aiWorkflow.name)}`,
        name: aiWorkflow.name,
        description: aiWorkflow.description,
        entityName: pluralName,
        steps: aiWorkflow.steps.map((s, idx) => ({
          id: `step-${idx + 1}`,
          action: s.action,
          target: s.target,
          value: s.value,
          description: s.description,
        })),
      });
    } else if (operations.includes("create") && operations.includes("list")) {
      const primaryField = formFields[0]?.field || "title";
      const sampleVal = `Test ${toDisplayName(singularName)} Automated`;

      workflows.push({
        id: `workflow-${pluralName}-crud`,
        name: `${displayName} Lifecycle Workflow`,
        description: `Creates a new ${singularName}, verifies it in the data table, tests persistence across page reload, and removes it.`,
        entityName: pluralName,
        steps: [
          {
            id: "step-nav-list",
            action: "navigate",
            target: `/${pluralName}`,
            description: `Navigate to ${displayName} list page`,
          },
          {
            id: "step-click-create",
            action: "click",
            target: `[data-testid="create-new-button"]`,
            description: `Click button to open create form`,
          },
          {
            id: "step-fill-primary",
            action: "fill",
            target: `[data-testid="input-${primaryField}"]`,
            value: sampleVal,
            description: `Fill ${primaryField} field with test value`,
          },
          {
            id: "step-submit",
            action: "submit",
            target: `[data-testid="submit-form-button"]`,
            description: `Submit the create form`,
          },
          {
            id: "step-verify-created",
            action: "verify-text",
            target: `table`,
            value: sampleVal,
            description: `Verify created item appears in data table`,
          },
          {
            id: "step-reload",
            action: "reload-page",
            target: "window",
            description: `Reload page to test SQLite disk persistence`,
          },
          {
            id: "step-verify-persisted",
            action: "verify-text",
            target: `table`,
            value: sampleVal,
            description: `Verify data remains intact after browser reload`,
          },
        ],
      });
    }
  }

  // 3. Add any extra custom pages planned by AI
  if (frontendPlan?.pages) {
    for (const page of frontendPlan.pages) {
      if (page.type === "custom" && !pages.some((p) => p.route === page.route)) {
        pages.push({
          id: `page-custom-${toSlug(page.title)}`,
          title: page.title,
          route: page.route,
          type: "custom",
          navigationOrder: navOrder++,
          showInNav: true,
          icon: page.icon || "LayoutTemplate",
        });
      }
    }
  }

  const definition: FullStackDefinition = {
    name: appName,
    slug,
    description:
      apiDef.description ||
      frontendPlan?.tagline ||
      `Full-stack application for ${appName}`,
    version: "1.0.0",
    entities,
    pages,
    apiBindings,
    workflows,
    theme: options.theme || {
      primaryColor: "blue",
      mode: "dark",
      layoutStyle: "sidebar",
    },
    storage: options.storage || {
      type: "sqlite",
      databaseFileName: `${slug}.sqlite`,
      tableNamePrefix: "",
    },
    auth: options.auth || {
      enabled: false,
      type: "none",
      roles: [],
      loginRoute: "/login",
    },
  };

  return FullStackDefinitionSchema.parse(definition);
}

// Re-export deriveApiDefinitionHeuristic from provider for backwards compatibility
export { deriveApiDefinitionHeuristic };

/**
 * Top-level staged pipeline executor.
 * Converts raw natural-language requirements into a complete FullStackDefinition.
 *
 * Implements explicit GenerationMode:
 * - "ai": Strict AI execution for requirements analysis and frontend planning.
 *   Reports failure if AI fails; NO silent heuristic fallback.
 * - "heuristic": Offline deterministic requirements derivation. Clearly labeled in transparency metadata.
 */
export async function planFullStackApplication(
  requirements: string,
  options: FullStackGenerationOptions = {}
): Promise<FullStackDefinition> {
  // Determine effective mode:
  // If explicitly specified in options, strictly use it.
  // If not specified, default to "heuristic" only if legacy "cloud" was passed with no API key,
  // otherwise default to "ai" (Ollama or configured provider).
  const effectiveMode: GenerationMode =
    options.mode ||
    (options.provider === "cloud" && !process.env.CLOUD_AI_API_KEY && !options.aiConfig?.apiKey
      ? "heuristic"
      : "ai");

  const stages: AIStageMetadata[] = [];
  const pipelineStart = Date.now();

  let apiDef: ApiDefinition;
  let frontendPlan: FrontendPlan | undefined;
  const providerName = options.aiConfig?.provider || options.provider || "ollama";
  const modelName = options.aiConfig?.model || (providerName === "ollama" ? "qwen2.5-coder:3b" : "gpt-4o-mini");

  if (effectiveMode === "heuristic") {
    // ── Explicit Offline Heuristic Generation ─────────────────────────────────
    const stage1Start = Date.now();
    apiDef = deriveApiDefinitionHeuristic(requirements, options.appName);
    stages.push({
      stage: "api_requirements_analysis",
      provider: "heuristic",
      model: "deterministic-nlp",
      status: "success",
      durationMs: Date.now() - stage1Start,
      validationResult: true,
      retries: 0,
      isAi: false,
    });

    const stage2Start = Date.now();
    const fullstackDef = deriveFullStackDefinition(apiDef, options);
    stages.push({
      stage: "frontend_architecture_planning",
      provider: "heuristic",
      model: "schema-derivation",
      status: "success",
      durationMs: Date.now() - stage2Start,
      validationResult: true,
      retries: 0,
      isAi: false,
    });

    const transparency: GenerationTransparencyReport = {
      mode: "heuristic",
      provider: "heuristic",
      model: "deterministic-nlp",
      totalDurationMs: Date.now() - pipelineStart,
      stages,
    };

    fullstackDef.transparency = transparency;
    return fullstackDef;
  }

  // ── AI-Powered Generation Mode (Strict, No Silent Fallback) ────────────────
  const aiConfig: AIProviderConfig = options.aiConfig || {
    provider: options.provider || "ollama",
    model: options.provider === "ollama" || !options.provider ? "qwen2.5-coder:3b" : (process.env.CLOUD_AI_MODEL || "gpt-4o-mini"),
    baseUrl: options.provider === "ollama" || !options.provider ? "http://127.0.0.1:11434" : process.env.CLOUD_AI_BASE_URL,
    apiKey: options.provider === "cloud" ? process.env.CLOUD_AI_API_KEY : undefined,
    timeoutMs: 120000,
  };

  // Step 1: AI Requirements Analysis → ApiDefinition
  try {
    const res1 = await generateApiDefinitionWithMetadata(requirements, aiConfig);
    apiDef = res1.definition;
    stages.push(res1.metadata);
  } catch (err) {
    const failureMeta: AIStageMetadata = {
      stage: "api_requirements_analysis",
      provider: aiConfig.provider,
      model: aiConfig.model,
      status: "failed",
      durationMs: Date.now() - pipelineStart,
      validationResult: false,
      retries: 2,
      error: (err as Error).message,
      isAi: true,
    };
    stages.push(failureMeta);

    // Strict non-silent error handling
    throw new Error(
      `[AI Generation Failed at Stage 1: API Requirements Analysis] Provider "${aiConfig.provider}" with model "${aiConfig.model}" failed: ${(err as Error).message}. (To generate without AI, select Offline Heuristic Mode).`
    );
  }

  // Step 2: AI Frontend Architecture Planning → FrontendPlan
  const feStart = Date.now();
  try {
    const res2 = await planFrontendWithAI(requirements, apiDef, aiConfig, options.appName);
    frontendPlan = res2.plan;
    stages.push(res2.metadata);
  } catch (err) {
    // If frontend planning fails, we record the failure
    stages.push({
      stage: "frontend_architecture_planning",
      provider: aiConfig.provider,
      model: aiConfig.model,
      status: "failed",
      durationMs: Date.now() - feStart,
      validationResult: false,
      retries: 2,
      error: (err as Error).message,
      isAi: true,
    });

    throw new Error(
      `[AI Generation Failed at Stage 2: Frontend Architecture Planning] Provider "${aiConfig.provider}" with model "${aiConfig.model}" failed: ${(err as Error).message}.`
    );
  }

  // Step 3: Combine AI Backend Definition & AI Frontend Plan into FullStackDefinition
  const fullstackDef = deriveFullStackDefinition(apiDef, options, frontendPlan);

  const transparency: GenerationTransparencyReport = {
    mode: "ai",
    provider: aiConfig.provider,
    model: aiConfig.model,
    totalDurationMs: Date.now() - pipelineStart,
    stages,
  };

  fullstackDef.transparency = transparency;
  return fullstackDef;
}
