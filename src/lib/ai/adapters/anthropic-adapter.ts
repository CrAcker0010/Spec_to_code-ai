import { z } from "zod";
import type { AIProviderAdapter } from "./adapter-interface";
import type {
  AIProviderConfig,
  AIModelInfo,
  AIConnectionTestResult,
} from "../types";
import { cleanAndParseJson, validateWithSchema } from "../json-parser";

export class AnthropicAdapter implements AIProviderAdapter {
  readonly id = "anthropic" as const;
  readonly name = "Anthropic Claude";

  private getApiKey(config?: AIProviderConfig): string | undefined {
    return config?.apiKey || process.env.ANTHROPIC_API_KEY;
  }

  private getBaseUrl(config?: AIProviderConfig): string {
    const raw = (config?.baseUrl || "https://api.anthropic.com").replace(/\/+$/, "");
    return raw.endsWith("/v1") ? raw : `${raw}/v1`;
  }

  private sanitizeMessage(msg: string, apiKey?: string): string {
    if (apiKey && apiKey.length > 4) {
      return msg.split(apiKey).join("[REDACTED]");
    }
    return msg;
  }

  async testConnection(config: AIProviderConfig): Promise<AIConnectionTestResult> {
    const apiKey = this.getApiKey(config);
    const baseUrl = this.getBaseUrl(config);
    if (!apiKey) {
      return {
        success: false,
        provider: "anthropic",
        error: "Anthropic API key is required. Provide an API key or set ANTHROPIC_API_KEY.",
      };
    }

    const start = Date.now();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    try {
      const res = await fetch(`${baseUrl}/models`, {
        headers: {
          "x-api-key": apiKey,
          "anthropic-version": "2023-06-01",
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
          provider: "anthropic",
          latencyMs,
          error: `Anthropic API returned HTTP ${res.status}: ${errorText.slice(0, 200)}`,
        };
      }

      const data = await res.json().catch(() => ({}));
      const rawList: any[] = Array.isArray(data?.data) ? data.data : [];
      const models: AIModelInfo[] = rawList.map((m) => ({
        id: m.id,
        name: m.display_name || m.id,
      }));

      // Fallback default models if list empty
      if (models.length === 0) {
        models.push(
          { id: "claude-3-5-sonnet-20241022", name: "Claude 3.5 Sonnet" },
          { id: "claude-3-5-haiku-20241022", name: "Claude 3.5 Haiku" }
        );
      }

      return {
        success: true,
        provider: "anthropic",
        latencyMs,
        models,
      };
    } catch (err) {
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;
      const isAbort = err instanceof Error && err.name === "AbortError";
      return {
        success: false,
        provider: "anthropic",
        latencyMs,
        error: isAbort
          ? "Connection to Anthropic timed out after 8000ms."
          : `Failed to connect to Anthropic: ${(err as Error).message}`,
      };
    }
  }

  async listModels(config: AIProviderConfig): Promise<AIModelInfo[]> {
    const result = await this.testConnection(config);
    if (!result.success || !result.models) {
      throw new Error(result.error || "Failed to list Anthropic models");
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
    const model = config.model || "claude-3-5-haiku-20241022";
    const timeoutMs = config.timeoutMs ?? 120000;

    if (!apiKey) {
      throw new Error(
        "Anthropic API key is required. Configure apiKey or set ANTHROPIC_API_KEY."
      );
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const res = await fetch(`${baseUrl}/messages`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": apiKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify({
          model,
          max_tokens: 4096,
          temperature: config.temperature ?? 0.1,
          system: systemPrompt,
          messages: [{ role: "user", content: userPrompt }],
        }),
        signal: controller.signal,
        cache: "no-store",
      });
      clearTimeout(timeout);

      if (!res.ok) {
        const errorText = await res.text().catch(() => "");
        throw new Error(
          `Anthropic generation failed (HTTP ${res.status}): ${errorText.slice(0, 300)}`
        );
      }

      const data = await res.json();
      const content = data?.content?.[0]?.text;
      if (typeof content !== "string" || !content.trim()) {
        throw new Error("Anthropic returned an empty response.");
      }
      return content;
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof Error && err.name === "AbortError") {
        throw new Error(`Anthropic request timed out after ${timeoutMs}ms.`);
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
      `Anthropic failed to generate valid structured output after ${attempts} attempts: ${lastError?.message}`
    );
  }
}
