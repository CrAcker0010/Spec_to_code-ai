import { z } from "zod";
import type { AIProviderAdapter } from "./adapters/adapter-interface";
import { OllamaAdapter } from "./adapters/ollama-adapter";
import { OpenAICompatibleAdapter } from "./adapters/openai-adapter";
import { GeminiAdapter } from "./adapters/gemini-adapter";
import { AnthropicAdapter } from "./adapters/anthropic-adapter";
import type {
  AIProviderType,
  AIProviderConfig,
  AIModelInfo,
  AIConnectionTestResult,
  GenerationTransparencyReport,
  AIStageMetadata,
} from "./types";
import { DEFAULT_OLLAMA_CONFIG } from "./types";

export class SharedAIService {
  private static instance: SharedAIService;
  private adapters = new Map<AIProviderType, AIProviderAdapter>();
  private activeConfig: AIProviderConfig = { ...DEFAULT_OLLAMA_CONFIG };

  private constructor() {
    // Register all supported adapters
    this.registerAdapter(new OllamaAdapter());
    this.registerAdapter(new OpenAICompatibleAdapter("openai", "OpenAI", "https://api.openai.com/v1"));
    this.registerAdapter(new OpenAICompatibleAdapter("cloud", "Cloud AI", process.env.CLOUD_AI_BASE_URL || "https://api.openai.com/v1"));
    this.registerAdapter(new OpenAICompatibleAdapter("groq", "Groq", "https://api.groq.com/openai/v1"));
    this.registerAdapter(new OpenAICompatibleAdapter("openrouter", "OpenRouter", "https://openrouter.ai/api/v1"));
    this.registerAdapter(new OpenAICompatibleAdapter("custom", "Custom OpenAI-Compatible", ""));
    this.registerAdapter(new GeminiAdapter());
    this.registerAdapter(new AnthropicAdapter());
  }

  public static getInstance(): SharedAIService {
    if (!SharedAIService.instance) {
      SharedAIService.instance = new SharedAIService();
    }
    return SharedAIService.instance;
  }

  public registerAdapter(adapter: AIProviderAdapter): void {
    this.adapters.set(adapter.id, adapter);
  }

  public getAdapter(provider: AIProviderType): AIProviderAdapter {
    const adapter = this.adapters.get(provider);
    if (!adapter) {
      throw new Error(`Unsupported AI provider: "${provider}". Supported providers: ${Array.from(this.adapters.keys()).join(", ")}`);
    }
    return adapter;
  }

  public getActiveConfig(): AIProviderConfig {
    return { ...this.activeConfig };
  }

  public setActiveConfig(config: Partial<AIProviderConfig>): void {
    this.activeConfig = {
      ...this.activeConfig,
      ...config,
    };
  }

  /**
   * Resolve external protocol adapter when using unified "cloud" (API) mode
   * based on validated endpoint URL, model identifier, or key prefix without
   * exposing separate provider cards to users.
   */
  public resolveEffectiveProvider(config: AIProviderConfig): AIProviderType {
    if (config.provider !== "cloud") {
      return config.provider;
    }

    const url = (config.baseUrl || "").toLowerCase().trim();
    const model = (config.model || "").toLowerCase().trim();
    const key = (config.apiKey || "").trim();

    if (
      url.includes("generativelanguage.googleapis.com") ||
      (!url && (model.startsWith("gemini") || key.startsWith("AIza")))
    ) {
      return "gemini";
    }

    if (
      url.includes("api.anthropic.com") ||
      (!url && (model.startsWith("claude") || key.startsWith("sk-ant-")))
    ) {
      return "anthropic";
    }

    if (url.includes("api.groq.com")) {
      return "groq";
    }

    if (url.includes("openrouter.ai")) {
      return "openrouter";
    }

    return "cloud";
  }

  public sanitizeErrorMessage(message: string, apiKey?: string): string {
    let cleaned = message
      .replace(/([?&](?:key|api_key|token)=)[^&\s]+/gi, "$1[REDACTED]")
      .replace(/(Bearer\s+)[A-Za-z0-9._\-]+/gi, "$1[REDACTED]");
    if (apiKey && apiKey.length > 4) {
      cleaned = cleaned.split(apiKey).join("[REDACTED]");
    }
    return cleaned;
  }

  /**
   * SSRF & safety checks on custom baseUrl.
   */
  public validateBaseUrl(provider: AIProviderType, baseUrl?: string): void {
    if (!baseUrl) return;
    try {
      const parsed = new URL(baseUrl);
      const host = parsed.hostname.toLowerCase();

      // Cloud metadata IP protection
      if (host === "169.254.169.254" || host.includes("metadata.google.internal")) {
        throw new Error("Access to cloud instance metadata services is forbidden.");
      }

      // Loopback is only allowed for local Ollama or explicit custom protocol
      if (provider !== "ollama" && (host === "localhost" || host === "127.0.0.1" || host === "::1")) {
        if (provider !== "custom") {
          throw new Error(`Localhost URLs are not permitted for external provider "${provider}".`);
        }
      }
    } catch (err) {
      if ((err as Error).message.includes("is forbidden") || (err as Error).message.includes("not permitted")) {
        throw err;
      }
      throw new Error(`Invalid base URL: "${baseUrl}"`);
    }
  }

  /**
   * Test connection to provider with optional config override.
   */
  public async testConnection(config?: Partial<AIProviderConfig>): Promise<AIConnectionTestResult> {
    const merged: AIProviderConfig = {
      ...this.activeConfig,
      ...config,
    };
    const effectiveProvider = this.resolveEffectiveProvider(merged);
    this.validateBaseUrl(effectiveProvider, merged.baseUrl);
    const adapter = this.getAdapter(effectiveProvider);
    const result = await adapter.testConnection({ ...merged, provider: effectiveProvider });
    if (result.error) {
      result.error = this.sanitizeErrorMessage(result.error, merged.apiKey);
    }
    return result;
  }

  /**
   * List available models from provider.
   */
  public async listModels(config?: Partial<AIProviderConfig>): Promise<AIModelInfo[]> {
    const merged: AIProviderConfig = {
      ...this.activeConfig,
      ...config,
    };
    const effectiveProvider = this.resolveEffectiveProvider(merged);
    this.validateBaseUrl(effectiveProvider, merged.baseUrl);
    const adapter = this.getAdapter(effectiveProvider);
    return adapter.listModels({ ...merged, provider: effectiveProvider });
  }

  /**
   * Generate structured JSON output with schema validation and retry loop.
   */
  public async generateStructured<T>(
    userPrompt: string,
    systemPrompt: string,
    schema: z.ZodType<T>,
    config?: Partial<AIProviderConfig>,
    maxRetries = 2
  ): Promise<{ data: T; raw: string; retries: number; metadata: AIStageMetadata }> {
    const merged: AIProviderConfig = {
      ...this.activeConfig,
      ...config,
    };
    const effectiveProvider = this.resolveEffectiveProvider(merged);
    this.validateBaseUrl(effectiveProvider, merged.baseUrl);
    const adapter = this.getAdapter(effectiveProvider);

    const start = Date.now();
    try {
      const result = await adapter.generateStructured(
        userPrompt,
        systemPrompt,
        schema,
        { ...merged, provider: effectiveProvider },
        maxRetries
      );
      const durationMs = Date.now() - start;

      const metadata: AIStageMetadata = {
        stage: "structured_generation",
        provider: effectiveProvider,
        model: merged.model,
        status: "success",
        durationMs,
        validationResult: true,
        retries: result.retries,
        isAi: true,
      };

      return {
        data: result.data,
        raw: result.raw,
        retries: result.retries,
        metadata,
      };
    } catch (err) {
      const durationMs = Date.now() - start;
      const safeError = this.sanitizeErrorMessage((err as Error).message, merged.apiKey);
      const metadata: AIStageMetadata = {
        stage: "structured_generation",
        provider: effectiveProvider,
        model: merged.model,
        status: "failed",
        durationMs,
        validationResult: false,
        retries: maxRetries,
        error: safeError,
        isAi: true,
      };
      throw Object.assign(new Error(safeError), { metadata });
    }
  }

  /**
   * Helper to return masked config safe for client-side transmission.
   */
  public getMaskedConfig(config?: AIProviderConfig): Record<string, unknown> {
    const target = config || this.activeConfig;
    let maskedKey = "";
    if (target.apiKey) {
      const len = target.apiKey.length;
      maskedKey = len > 8 ? `${target.apiKey.slice(0, 4)}...${target.apiKey.slice(-4)}` : "••••••••";
    }
    return {
      provider: target.provider,
      model: target.model,
      baseUrl: target.baseUrl,
      apiKeyMasked: maskedKey,
      hasApiKey: Boolean(target.apiKey),
      timeoutMs: target.timeoutMs,
      temperature: target.temperature,
    };
  }
}

export const sharedAIService = SharedAIService.getInstance();
