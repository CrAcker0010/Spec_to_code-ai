/**
 * POST /api/build-fullstack
 *
 * Full-Stack Generation & Verification Pipeline:
 * 1. Validates requirements and options (including AI provider & explicit generation mode)
 * 2. Runs staged AI pipeline: requirements → ApiDefinition → Frontend Architecture Plan → FullStackDefinition
 * 3. Generates complete frontend (React/Vite), backend (Express/SQLite), and test suites
 * 4. Bundles into standalone downloadable ZIP
 * 5. Executes runtime verification: Functional, Contract, Security, Frontend, and E2E tests
 * 6. Returns definition, file previews, ZIP base64, empirical verification report, and generation transparency
 */

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { planFullStackApplication } from "@/lib/fullstack/pipeline";
import { generateFullStackProject, buildFullStackZip } from "@/lib/fullstack/codegen-project";
import { verifyFullStackProject } from "@/lib/fullstack/verifier";

const RequestSchema = z.object({
  requirements: z.string().trim().min(10, "Requirements must be at least 10 characters").max(5000),
  provider: z
    .enum(["ollama", "openai", "gemini", "anthropic", "groq", "openrouter", "custom", "cloud"])
    .optional()
    .default("ollama"),
  mode: z.enum(["ai", "heuristic"]).optional().default("ai"),
  aiConfig: z
    .object({
      provider: z.enum(["ollama", "openai", "gemini", "anthropic", "groq", "openrouter", "custom", "cloud"]),
      model: z.string(),
      baseUrl: z.string().optional(),
      apiKey: z.string().optional(),
      timeoutMs: z.number().optional(),
      temperature: z.number().optional(),
    })
    .optional(),
  appName: z.string().trim().optional(),
  themeColor: z.enum(["blue", "indigo", "emerald", "violet", "cyan", "slate"]).optional().default("blue"),
  storageType: z.enum(["sqlite", "in-memory"]).optional().default("sqlite"),
  authEnabled: z.boolean().optional().default(false),
  runVerification: z.boolean().optional().default(true),
});

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const validation = RequestSchema.safeParse(body);

    if (!validation.success) {
      return NextResponse.json(
        {
          success: false,
          error: "Invalid request. Please provide at least 10 characters of application requirements.",
          details: validation.error.format(),
        },
        { status: 400 }
      );
    }

    const {
      requirements,
      provider,
      mode,
      aiConfig,
      appName,
      themeColor,
      storageType,
      authEnabled,
      runVerification,
    } = validation.data;

    // ── STAGE 1 & 2: Plan Full-Stack Application ─────────────────────────────
    const definition = await planFullStackApplication(requirements, {
      appName,
      provider,
      mode,
      aiConfig,
      theme: {
        primaryColor: themeColor,
        mode: "dark",
        layoutStyle: "sidebar",
      },
      storage: {
        type: storageType,
        databaseFileName: `${(appName || "app").toLowerCase().replace(/[^a-z0-9]/g, "-")}.sqlite`,
        tableNamePrefix: "",
      },
      auth: {
        enabled: authEnabled,
        type: authEnabled ? "bearer" : "none",
        roles: ["admin", "user"],
        loginRoute: "/auth/login",
      },
    });

    // ── STAGE 3 to 7: Generate Complete Project File Tree ────────────────────
    const projectFiles = generateFullStackProject(definition);

    // ── Build Downloadable ZIP ────────────────────────────────────────────────
    const zipBuffer = await buildFullStackZip(definition, projectFiles);
    const zipBase64 = zipBuffer.toString("base64");

    // Build previews for frontend inspection
    const filePreviews: Record<string, string> = {};
    for (const f of projectFiles) {
      filePreviews[f.path] =
        f.content.length > 3500
          ? f.content.slice(0, 3500) + "\n\n// ... [truncated for preview]"
          : f.content;
    }

    // ── STAGE 8 to 11: Execute Real Automated Verification Harness ───────────
    let verificationReport = null;
    if (runVerification) {
      verificationReport = await verifyFullStackProject(definition, projectFiles);
    }

    return NextResponse.json({
      success: true,
      definition,
      filesCount: projectFiles.length,
      filePaths: projectFiles.map((f) => f.path),
      previews: filePreviews,
      zipBase64,
      verification: verificationReport,
      transparency: definition.transparency,
    });
  } catch (error) {
    console.error("Full-stack application generation error:", error);
    const message = error instanceof Error ? error.message : "Unknown generation error";
    return NextResponse.json(
      {
        success: false,
        error: message,
      },
      { status: 500 }
    );
  }
}
