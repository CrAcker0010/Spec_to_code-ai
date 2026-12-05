/**
 * POST /api/ai
 *
 * Unified AI Management & Discovery API:
 * - test-connection: validates provider connectivity, latency & discovers installed models
 * - list-models: returns installed / supported models for the provider
 * - get-config: returns active server configuration with sensitive credentials masked
 * - set-config: updates server-side session AI configuration
 */

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { sharedAIService } from "@/lib/ai/shared-service";
import type { AIProviderConfig, AIProviderType } from "@/lib/ai/types";

const ProviderEnum = z.enum([
  "ollama",
  "openai",
  "gemini",
  "anthropic",
  "groq",
  "openrouter",
  "custom",
  "cloud",
]);

const ConfigSchema = z.object({
  provider: ProviderEnum.optional(),
  model: z.string().optional(),
  baseUrl: z.string().optional(),
  apiKey: z.string().optional(),
  timeoutMs: z.number().int().min(1000).max(300000).optional(),
  temperature: z.number().min(0).max(2).optional(),
});

const RequestSchema = z.object({
  action: z.enum(["test-connection", "list-models", "get-config", "set-config"]),
  config: ConfigSchema.optional(),
});

export async function POST(request: NextRequest) {
  try {
    const body = await request.json().catch(() => ({}));
    const parsed = RequestSchema.safeParse(body);

    if (!parsed.success) {
      return NextResponse.json(
        {
          success: false,
          error: "Invalid request payload.",
          details: parsed.error.issues,
        },
        { status: 400 }
      );
    }

    const { action, config } = parsed.data;

    switch (action) {
      case "test-connection": {
        const result = await sharedAIService.testConnection(config as Partial<AIProviderConfig>);
        return NextResponse.json(result);
      }

      case "list-models": {
        try {
          const models = await sharedAIService.listModels(config as Partial<AIProviderConfig>);
          return NextResponse.json({
            success: true,
            provider: config?.provider || sharedAIService.getActiveConfig().provider,
            models,
          });
        } catch (err) {
          return NextResponse.json(
            {
              success: false,
              provider: config?.provider || sharedAIService.getActiveConfig().provider,
              error: (err as Error).message,
            },
            { status: 400 }
          );
        }
      }

      case "get-config": {
        const masked = sharedAIService.getMaskedConfig();
        return NextResponse.json({
          success: true,
          config: masked,
        });
      }

      case "set-config": {
        if (config) {
          sharedAIService.setActiveConfig(config as Partial<AIProviderConfig>);
        }
        const masked = sharedAIService.getMaskedConfig();
        return NextResponse.json({
          success: true,
          config: masked,
        });
      }

      default:
        return NextResponse.json(
          { success: false, error: "Unsupported action." },
          { status: 400 }
        );
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : "Internal server error";
    return NextResponse.json(
      {
        success: false,
        error: message,
      },
      { status: 500 }
    );
  }
}
