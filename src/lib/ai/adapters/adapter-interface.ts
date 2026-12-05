import { z } from "zod";
import type {
  AIProviderType,
  AIProviderConfig,
  AIModelInfo,
  AIConnectionTestResult,
} from "../types";

export interface AIProviderAdapter {
  readonly id: AIProviderType;
  readonly name: string;

  /**
   * Test connection to the provider and retrieve available models where supported.
   */
  testConnection(config: AIProviderConfig): Promise<AIConnectionTestResult>;

  /**
   * List available models from the provider endpoint where supported.
   */
  listModels(config: AIProviderConfig): Promise<AIModelInfo[]>;

  /**
   * Execute raw text completion with system and user prompts.
   */
  generateText(
    userPrompt: string,
    systemPrompt: string,
    config: AIProviderConfig
  ): Promise<string>;

  /**
   * Execute structured JSON completion validated against a Zod schema,
   * with optional bounded repair loop.
   */
  generateStructured<T>(
    userPrompt: string,
    systemPrompt: string,
    schema: z.ZodType<T>,
    config: AIProviderConfig,
    maxRetries?: number
  ): Promise<{ data: T; raw: string; retries: number }>;
}
