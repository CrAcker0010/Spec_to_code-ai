import { z } from "zod";
import type { AIProviderAdapter } from "./adapter-interface";
import type {
  AIProviderConfig,
  AIModelInfo,
  AIConnectionTestResult,
} from "../types";
import { cleanAndParseJson, validateWithSchema } from "../json-parser";

export class GeminiAdapter implements AIProviderAdapter {
  readonly id = "gemini" as const;
  readonly name = "Google Gemini";

  private getApiKey(config?: AIProviderConfig): string | undefined {
    return config?.apiKey || process.env.GEMINI_API_KEY;
  }

  private getBaseUrl(config?: AIProviderConfig): string {
    const raw = config?.baseUrl || "https://generativelanguage.googleapis.com";
    return raw.replace(/\/+$/, "");
  }

  private sanitizeMessage(msg: string, apiKey?: string): string {
    let cleaned = msg.replace(/([?&]key=)[^&\s]+/gi, "$1[REDACTED]");
    if (apiKey && apiKey.length > 4) {
      cleaned = cleaned.split(apiKey).join("[REDACTED]");
    }
    return cleaned;
  }

  async testConnection(config: AIProviderConfig): Promise<AIConnectionTestResult> {
    const apiKey = this.getApiKey(config);
    const baseUrl = this.getBaseUrl(config);
    if (!apiKey) {
      return {
        success: false,
        provider: "gemini",
        error: "Google Gemini API key is required. Provide an API key or set GEMINI_API_KEY.",
      };
    }

    const start = Date.now();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    try {
      const res = await fetch(
        `${baseUrl}/v1beta/models?key=${apiKey}`,
        { signal: controller.signal, cache: "no-store" }
      );
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;

      if (!res.ok) {
        const errorText = await res.text().catch(() => "");
        return {
          success: false,
          provider: "gemini",
          latencyMs,
          error: this.sanitizeMessage(
            `Gemini API returned HTTP ${res.status}: ${errorText.slice(0, 200)}`,
            apiKey
          ),
        };
      }

      const data = await res.json().catch(() => ({}));
      const rawModels: any[] = Array.isArray(data?.models) ? data.models : [];
      const models: AIModelInfo[] = rawModels
        .filter((m) => m.name && m.supportedGenerationMethods?.includes("generateContent"))
        .slice(0, 30)
        .map((m) => ({
          id: m.name.replace(/^models\//, ""),
          name: m.displayName || m.name.replace(/^models\//, ""),
          details: { description: m.description },
        }));

      return {
        success: true,
        provider: "gemini",
        latencyMs,
        models,
      };
    } catch (err) {
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;
      const isAbort = err instanceof Error && err.name === "AbortError";
      return {
        success: false,
        provider: "gemini",
        latencyMs,
        error: isAbort
          ? "Connection to Google Gemini timed out after 8000ms."
          : this.sanitizeMessage(`Failed to connect to Google Gemini: ${(err as Error).message}`, apiKey),
      };
    }
  }

  async listModels(config: AIProviderConfig): Promise<AIModelInfo[]> {
    const result = await this.testConnection(config);
    if (!result.success || !result.models) {
      throw new Error(result.error || "Failed to list Google Gemini models");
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
    const model = (config.model || "gemini-1.5-flash").replace(/^models\//, "");
    const timeoutMs = config.timeoutMs ?? 120000;

    if (!apiKey) {
      throw new Error(
        "Gemini API key is required. Configure apiKey or set GEMINI_API_KEY."
      );
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const res = await fetch(
        `${baseUrl}/v1beta/models/${model}:generateContent?key=${apiKey}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            systemInstruction: {
              parts: [{ text: systemPrompt }],
            },
            contents: [
              {
                role: "user",
                parts: [{ text: userPrompt }],
              },
            ],
            generationConfig: {
              temperature: config.temperature ?? 0.1,
              responseMimeType: "application/json",
            },
          }),
          signal: controller.signal,
          cache: "no-store",
        }
      );
      clearTimeout(timeout);

      if (!res.ok) {
        const errorText = await res.text().catch(() => "");
        throw new Error(
          this.sanitizeMessage(
            `Gemini generation failed (HTTP ${res.status}): ${errorText.slice(0, 300)}`,
            apiKey
          )
        );
      }

      const data = await res.json();
      const content = data?.candidates?.[0]?.content?.parts?.[0]?.text;
      if (typeof content !== "string" || !content.trim()) {
        throw new Error("Gemini returned an empty response.");
      }
      return content;
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof Error && err.name === "AbortError") {
        throw new Error(`Gemini request timed out after ${timeoutMs}ms.`);
      }
      if (err instanceof Error) {
        throw new Error(this.sanitizeMessage(err.message, apiKey));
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
      `Gemini failed to generate valid structured output after ${attempts} attempts: ${lastError?.message}`
    );
  }
}
