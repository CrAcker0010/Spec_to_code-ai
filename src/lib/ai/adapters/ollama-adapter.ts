import { z } from "zod";
import type { AIProviderAdapter } from "./adapter-interface";
import type {
  AIProviderConfig,
  AIModelInfo,
  AIConnectionTestResult,
} from "../types";
import { cleanAndParseJson, validateWithSchema } from "../json-parser";

export class OllamaAdapter implements AIProviderAdapter {
  readonly id = "ollama" as const;
  readonly name = "Local Ollama";

  private getBaseUrl(config?: AIProviderConfig): string {
    const raw = config?.baseUrl || process.env.OLLAMA_BASE_URL || "http://localhost:11434";
    return raw.replace(/\/+$/, "");
  }

  private async fetchWithLocalhostFallback(
    baseUrl: string,
    path: string,
    init: RequestInit
  ): Promise<Response> {
    try {
      return await fetch(`${baseUrl}${path}`, init);
    } catch (err) {
      // On Windows/Node, localhost may resolve to ::1 while Ollama listens on 127.0.0.1
      if (baseUrl.includes("//localhost")) {
        const ipv4Url = baseUrl.replace("//localhost", "//127.0.0.1");
        return await fetch(`${ipv4Url}${path}`, init);
      }
      throw err;
    }
  }

  async testConnection(config: AIProviderConfig): Promise<AIConnectionTestResult> {
    const baseUrl = this.getBaseUrl(config);
    const start = Date.now();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 3000);

    try {
      const res = await this.fetchWithLocalhostFallback(baseUrl, "/api/tags", {
        signal: controller.signal,
        cache: "no-store",
      });
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;

      if (!res.ok) {
        return {
          success: false,
          provider: "ollama",
          latencyMs,
          error: `Ollama returned HTTP ${res.status}: ${res.statusText}`,
        };
      }

      const data = await res.json();
      const rawModels: any[] = Array.isArray(data?.models) ? data.models : [];
      const models: AIModelInfo[] = rawModels.map((m) => ({
        id: m.name || m.model,
        name: m.name || m.model,
        size: m.size,
        modifiedAt: m.modified_at,
        details: m.details,
      }));

      return {
        success: true,
        provider: "ollama",
        latencyMs,
        models,
      };
    } catch (err) {
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;
      const isAbort = err instanceof Error && err.name === "AbortError";
      return {
        success: false,
        provider: "ollama",
        latencyMs,
        error: isAbort
          ? `Connection to Ollama timed out at ${baseUrl} after 3000ms. Verify Ollama is running.`
          : `Cannot connect to Ollama daemon at ${baseUrl}: ${(err as Error).message}. Verify Ollama is running.`,
      };
    }
  }

  async listModels(config: AIProviderConfig): Promise<AIModelInfo[]> {
    const baseUrl = this.getBaseUrl(config);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);

    try {
      const res = await this.fetchWithLocalhostFallback(baseUrl, "/api/tags", {
        signal: controller.signal,
        cache: "no-store",
      });
      clearTimeout(timeout);
      if (!res.ok) {
        throw new Error(`Failed to list Ollama models: HTTP ${res.status}`);
      }
      const data = await res.json();
      const rawModels: any[] = Array.isArray(data?.models) ? data.models : [];
      return rawModels.map((m) => ({
        id: m.name || m.model,
        name: m.name || m.model,
        size: m.size,
        modifiedAt: m.modified_at,
        details: m.details,
      }));
    } catch (err) {
      clearTimeout(timeout);
      throw new Error(
        `Failed to retrieve models from Ollama at ${baseUrl}: ${(err as Error).message}`
      );
    }
  }

  async generateText(
    userPrompt: string,
    systemPrompt: string,
    config: AIProviderConfig
  ): Promise<string> {
    const baseUrl = this.getBaseUrl(config);
    const model = config.model || process.env.OLLAMA_MODEL || "qwen2.5-coder:3b";
    const timeoutMs = config.timeoutMs ?? 120000;

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const res = await this.fetchWithLocalhostFallback(baseUrl, "/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model,
          stream: false,
          format: "json",
          options: {
            temperature: config.temperature ?? 0.1,
            num_predict: 2048,
          },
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
          `Ollama generation failed (HTTP ${res.status}): ${errorText.slice(0, 300)}`
        );
      }

      const data = await res.json();
      const content = data?.message?.content;
      if (typeof content !== "string" || !content.trim()) {
        throw new Error("Ollama returned an empty response.");
      }
      return content;
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof Error && err.name === "AbortError") {
        throw new Error(`Ollama generation timed out after ${timeoutMs}ms.`);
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
    let lastRaw = "";

    while (attempts <= maxRetries) {
      try {
        const raw = await this.generateText(currentPrompt, systemPrompt, config);
        lastRaw = raw;
        const parsed = cleanAndParseJson(raw);
        const data = validateWithSchema(parsed, schema);
        return { data, raw, retries: attempts };
      } catch (err) {
        lastError = err as Error;
        attempts++;
        if (attempts <= maxRetries) {
          // Construct bounded targeted repair prompt
          currentPrompt = `${userPrompt}\n\nIMPORTANT: Your previous response failed with the following validation error:\n${lastError.message}\nPlease return ONLY corrected valid JSON conforming to the exact schema specification.`;
        }
      }
    }

    throw new Error(
      `Ollama failed to generate valid structured output after ${attempts} attempts. Last error: ${lastError?.message || "Unknown validation error"}`
    );
  }
}
