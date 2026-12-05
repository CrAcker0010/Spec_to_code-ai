import { z } from "zod";

// ── Provider Identification ───────────────────────────────────────────────────

export type AIProviderType =
  | "ollama"
  | "openai"
  | "gemini"
  | "anthropic"
  | "groq"
  | "openrouter"
  | "custom"
  | "cloud"; // preserved for backwards compatibility with existing UI/API

export type GenerationMode = "ai" | "heuristic";

export interface AIProviderConfig {
  provider: AIProviderType;
  model: string;
  baseUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  temperature?: number;
}

export interface AIModelInfo {
  id: string;
  name: string;
  size?: number;
  modifiedAt?: string;
  details?: Record<string, unknown>;
}

export interface AIConnectionTestResult {
  success: boolean;
  provider: AIProviderType;
  latencyMs?: number;
  error?: string;
  models?: AIModelInfo[];
}

// ── Generation Transparency Metadata ──────────────────────────────────────────

export interface AIStageMetadata {
  stage: string;
  provider: string;
  model: string;
  status: "success" | "failed" | "skipped";
  durationMs: number;
  validationResult: boolean;
  retries: number;
  error?: string;
  isAi: boolean;
}

export interface GenerationTransparencyReport {
  mode: GenerationMode;
  provider: string;
  model: string;
  totalDurationMs: number;
  stages: AIStageMetadata[];
}

// ── AI Frontend Planning Schema ───────────────────────────────────────────────

export const FrontendPagePlanSchema = z.object({
  title: z.string().min(1),
  route: z.string().min(1),
  type: z.enum(["dashboard", "list", "detail", "create", "edit", "custom"]),
  entityName: z.string().optional(),
  icon: z.string().optional(),
  description: z.string().optional(),
});
export type FrontendPagePlan = z.infer<typeof FrontendPagePlanSchema>;

export const WorkflowStepPlanSchema = z.object({
  action: z.enum(["navigate", "click", "fill", "select", "submit", "verify-text", "verify-element", "reload-page"]),
  target: z.string().min(1),
  value: z.string().optional(),
  description: z.string(),
});
export type WorkflowStepPlan = z.infer<typeof WorkflowStepPlanSchema>;

export const UserWorkflowPlanSchema = z.object({
  name: z.string().min(1),
  description: z.string(),
  entityName: z.string(),
  steps: z.array(WorkflowStepPlanSchema).min(1),
});
export type UserWorkflowPlan = z.infer<typeof UserWorkflowPlanSchema>;

export const FrontendPlanSchema = z.object({
  appName: z.string().min(1),
  tagline: z.string().default(""),
  pages: z.array(FrontendPagePlanSchema).min(1),
  workflows: z.array(UserWorkflowPlanSchema).default([]),
  dashboardMetrics: z.array(z.string()).default([]),
});
export type FrontendPlan = z.infer<typeof FrontendPlanSchema>;

// ── Default Provider Configurations ───────────────────────────────────────────

export const DEFAULT_OLLAMA_CONFIG: AIProviderConfig = {
  provider: "ollama",
  model: "qwen2.5-coder:3b",
  baseUrl: "http://localhost:11434",
  timeoutMs: 120000,
  temperature: 0.1,
};
