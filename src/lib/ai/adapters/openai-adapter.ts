import { z } from "zod";
import type { AIProviderAdapter } from "./adapter-interface";
import type {
  AIProviderType,
  AIProviderConfig,
  AIModelInfo,
  AIConnectionTestResult,
} from "../types";
import { cleanAndParseJson, validateWithSchema } from "../json-parser";

export class OpenAICompatibleAdapter implements AIProviderAdapter {
  readonly id: AIProviderType;
  readonly name: string;
  private defaultBaseUrl: string;

  constructor(
    id: AIProviderType = "openai",
    name = "OpenAI",
    defaultBaseUrl = "https://api.openai.com/v1"
  ) {
    this.id = id;
    this.name = name;
    this.defaultBaseUrl = defaultBaseUrl;
  }

  private getBaseUrl(config?: AIProviderConfig): string {
    if (config?.baseUrl) return config.baseUrl.replace(/\/+$/, "");
    if (this.id === "cloud" && process.env.CLOUD_AI_BASE_URL) {
      return process.env.CLOUD_AI_BASE_URL.replace(/\/+$/, "");
    }
    return this.defaultBaseUrl.replace(/\/+$/, "");
  }

  private sanitizeMessage(msg: string, apiKey?: string): string {
    let cleaned = msg.replace(/(Bearer\s+)[A-Za-z0-9._\-]+/gi, "$1[REDACTED]");
    if (apiKey && apiKey.length > 4) {
      cleaned = cleaned.split(apiKey).join("[REDACTED]");
    }
    return cleaned;
  }

  private getApiKey(config?: AIProviderConfig): string | undefined {
    if (config?.apiKey) return config.apiKey;
    if (this.id === "cloud") return process.env.CLOUD_AI_API_KEY;
    if (this.id === "openai") return process.env.OPENAI_API_KEY;
    if (this.id === "groq") return process.env.GROQ_API_KEY;
    if (this.id === "openrouter") return process.env.OPENROUTER_API_KEY;
    return undefined;
  }

  async testConnection(config: AIProviderConfig): Promise<AIConnectionTestResult> {
    const apiKey = this.getApiKey(config);
    const baseUrl = this.getBaseUrl(config);

    if (!apiKey) {
      return {
        success: false,
        provider: this.id,
        error: `API key is required for ${this.name}. Set API key in settings or environment variable.`,
      };
    }

    const start = Date.now();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    try {
      const res = await fetch(`${baseUrl}/models`, {
        headers: {
          Authorization: `Bearer ${apiKey}`,
        },
        signal: controller.signal,
        cache: "no-store",
      });
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;

      if (!res.ok) {
        const errorText = await res.text().catch(() => "");
        return {
          success: false,
          provider: this.id,
          latencyMs,
          error: `${this.name} API returned HTTP ${res.status}: ${errorText.slice(0, 200)}`,
        };
      }

      const data = await res.json().catch(() => ({}));
      const rawList: any[] = Array.isArray(data?.data) ? data.data : [];
      const models: AIModelInfo[] = rawList.slice(0, 50).map((m) => ({
        id: m.id || m.name,
        name: m.id || m.name,
      }));

      return {
        success: true,
        provider: this.id,
        latencyMs,
        models,
      };
    } catch (err) {
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;
      const isAbort = err instanceof Error && err.name === "AbortError";
      return {
        success: false,
        provider: this.id,
        latencyMs,
        error: isAbort
          ? `Connection to ${this.name} timed out after 8000ms.`
          : this.sanitizeMessage(`Failed to connect to ${this.name}: ${(err as Error).message}`, apiKey),
      };
    }
  }

  async listModels(config: AIProviderConfig): Promise<AIModelInfo[]> {
    const result = await this.testConnection(config);
    if (!result.success || !result.models) {
      throw new Error(result.error || `Failed to list models for ${this.name}`);
    }
    return result.models;
  }

  async generateText(
    userPrompt: string,
    systemPrompt: string,
    config: AIProviderConfig
  ): Promise<string> {
    const apiKey = this.getApiKey(config);
    const baseUrl = this.getBaseUrl(config);
    const model = config.model || (this.id === "cloud" ? process.env.CLOUD_AI_MODEL : "gpt-4o-mini") || "gpt-4o-mini";
    const timeoutMs = config.timeoutMs ?? 120000;

    if (!apiKey) {
      throw new Error(
        `API key is not configured for ${this.name}. Provide apiKey in config or set environment variable.`
      );
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const res = await fetch(`${baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          temperature: config.temperature ?? 0.1,
          response_format: { type: "json_object" },
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: userPrompt },
          ],
        }),
        signal: controller.signal,
        cache: "no-store",
      });
      clearTimeout(timeout);

      if (!res.ok) {
        const errorText = await res.text().catch(() => "");
        throw new Error(
          `${this.name} request failed (HTTP ${res.status}): ${errorText.slice(0, 300)}`
        );
      }

      const data = await res.json();
      const content = data?.choices?.[0]?.message?.content;
      if (typeof content !== "string" || !content.trim()) {
        throw new Error(`${this.name} returned an empty response.`);
      }
      return content;
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof Error && err.name === "AbortError") {
        throw new Error(`${this.name} request timed out after ${timeoutMs}ms.`);
      }
      throw err;
    }
  }

  async generateStructured<T>(
    userPrompt: string,
    systemPrompt: string,
    schema: z.ZodType<T>,
    config: AIProviderConfig,
    maxRetries = 2
  ): Promise<{ data: T; raw: string; retries: number }> {
    let currentPrompt = userPrompt;
    let lastError: Error | null = null;
    let attempts = 0;

    while (attempts <= maxRetries) {
      try {
        const raw = await this.generateText(currentPrompt, systemPrompt, config);
        const parsed = cleanAndParseJson(raw);
        const data = validateWithSchema(parsed, schema);
        return { data, raw, retries: attempts };
      } catch (err) {
        lastError = err as Error;
        attempts++;
        if (attempts <= maxRetries) {
          currentPrompt = `${userPrompt}\n\nIMPORTANT: Your previous output failed schema validation:\n${lastError.message}\nReturn ONLY valid JSON matching the exact required schema.`;
        }
      }
    }

    throw new Error(
      `${this.name} failed to generate valid structured output after ${attempts} attempts: ${lastError?.message}`
    );
  }
}
