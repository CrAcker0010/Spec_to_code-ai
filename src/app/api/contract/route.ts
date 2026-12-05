/**
 * POST /api/contract
 *
 * OpenAPI Contract Testing & Discovery Endpoint:
 * - action: "parse": Ingests and inspects OpenAPI 3.0 / 3.1 JSON or YAML specs
 * - action: "discover-url": Probes an API base URL for standard OpenAPI documentation
 * - action: "manual": Configures endpoints manually and generates a synthetic OpenAPI specification
 * - action: "plan": Dynamically generates a test plan and classifies OWASP security opportunities
 * - action: "test": Executes contract verification against a target API
 */

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { parseOpenApiDocument } from "@/lib/contract/parser";
import { discoverOperations } from "@/lib/contract/discovery";
import { runContractTestSuite } from "@/lib/contract/runner";
import { discoverOpenApiFromUrl, buildInventoryFromSummary } from "@/lib/discovery/url-discovery";
import { buildInventoryFromManualEndpoints } from "@/lib/discovery/manual";
import { generateTestPlan } from "@/lib/discovery/planner";

const ParseActionSchema = z.object({
  action: z.literal("parse"),
  specContent: z.string().min(1, "Specification content cannot be empty"),
});

const DiscoverUrlActionSchema = z.object({
  action: z.literal("discover-url"),
  baseUrl: z.string().trim().min(1, "Base URL is required"),
});

const ManualEndpointSchema = z.object({
  id: z.string().min(1),
  path: z.string().min(1),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  summary: z.string().optional(),
  description: z.string().optional(),
  parameters: z.array(
    z.object({
      name: z.string(),
      in: z.enum(["path", "query", "header", "cookie"]),
      required: z.boolean(),
      type: z.enum(["string", "integer", "number", "boolean", "array", "object"]).optional(),
      description: z.string().optional(),
      example: z.unknown().optional(),
    })
  ).default([]),
  requestBody: z.object({
    required: z.boolean().optional(),
    contentType: z.string().optional(),
    schema: z.record(z.string(), z.unknown()).optional(),
    sampleBody: z.unknown().optional(),
  }).optional(),
  expectedStatus: z.number().int().min(100).max(599).default(200),
  expectedResponseSchema: z.record(z.string(), z.unknown()).optional(),
  authRequired: z.boolean().optional(),
  authType: z.enum(["none", "bearer", "apiKey", "basic", "oauth2", "openIdConnect", "custom"]).optional(),
  tags: z.array(z.string()).optional(),
});

const ManualActionSchema = z.object({
  action: z.literal("manual"),
  apiTitle: z.string().trim().min(1).default("Custom API"),
  apiVersion: z.string().default("1.0.0"),
  endpoints: z.array(ManualEndpointSchema).min(1, "At least one endpoint is required"),
});

const PlanActionSchema = z.object({
  action: z.literal("plan"),
  specContent: z.string().min(1, "Specification content is required to generate a test plan"),
});

const TestActionSchema = z.object({
  action: z.literal("test"),
  baseUrl: z.string().trim().min(1, "Base URL is required"),
  specContent: z.string().min(1, "Specification content is required"),
  selectedOperations: z.array(z.string()).optional(),
  fixtures: z.record(
    z.string(),
    z.object({
      pathParams: z.record(z.string(), z.union([z.string(), z.number()])).optional(),
      queryParams: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
      headers: z.record(z.string(), z.string()).optional(),
      body: z.unknown().optional(),
      confirmedDestructive: z.boolean().optional(),
    })
  ).optional(),
  timeoutMs: z.number().int().min(100).max(15000).default(5000),
});

const RequestSchema = z.discriminatedUnion("action", [
  ParseActionSchema,
  DiscoverUrlActionSchema,
  ManualActionSchema,
  PlanActionSchema,
  TestActionSchema,
]);

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const validation = RequestSchema.safeParse(body);

    if (!validation.success) {
      return NextResponse.json(
        {
          success: false,
          error: "Invalid contract/discovery request payload.",
          details: validation.error.format(),
        },
        { status: 400 }
      );
    }

    const data = validation.data;

    // Action 1: Parse and Discover Endpoints from OpenAPI document
    if (data.action === "parse") {
      try {
        const doc = parseOpenApiDocument(data.specContent);
        const summary = discoverOperations(doc);
        const inventory = buildInventoryFromSummary(summary, "openapi-import");

        return NextResponse.json({
          success: true,
          summary,
          inventory,
        });
      } catch (parseErr) {
        return NextResponse.json(
          {
            success: false,
            error: parseErr instanceof Error ? parseErr.message : "Failed to parse OpenAPI document",
          },
          { status: 400 }
        );
      }
    }

    // Action 2: Discover OpenAPI from URL (Mode B)
    if (data.action === "discover-url") {
      try {
        const result = await discoverOpenApiFromUrl(data.baseUrl);
        return NextResponse.json(result, { status: result.success ? 200 : 404 });
      } catch (urlErr) {
        return NextResponse.json(
          {
            success: false,
            baseUrl: data.baseUrl,
            error: urlErr instanceof Error ? urlErr.message : "URL discovery failed",
          },
          { status: 500 }
        );
      }
    }

    // Action 3: Build from Manual Endpoints (Mode C)
    if (data.action === "manual") {
      try {
        const { inventory, syntheticSpec } = buildInventoryFromManualEndpoints(
          data.apiTitle,
          data.endpoints,
          data.apiVersion
        );
        const doc = parseOpenApiDocument(syntheticSpec);
        const summary = discoverOperations(doc);

        return NextResponse.json({
          success: true,
          inventory,
          summary,
          syntheticSpec,
        });
      } catch (manualErr) {
        return NextResponse.json(
          {
            success: false,
            error: manualErr instanceof Error ? manualErr.message : "Failed to build manual endpoint definition",
          },
          { status: 400 }
        );
      }
    }

    // Action 4: Generate Dynamic Test Plan & Classify Security Opportunities
    if (data.action === "plan") {
      try {
        const doc = parseOpenApiDocument(data.specContent);
        const summary = discoverOperations(doc);
        const inventory = buildInventoryFromSummary(summary, "openapi-import");
        const testPlan = generateTestPlan(inventory);

        return NextResponse.json({
          success: true,
          plan: testPlan,
        });
      } catch (planErr) {
        return NextResponse.json(
          {
            success: false,
            error: planErr instanceof Error ? planErr.message : "Failed to generate test plan",
          },
          { status: 400 }
        );
      }
    }

    // Action 5: Execute Contract Tests
    if (data.action === "test") {
      try {
        const suiteResponse = await runContractTestSuite({
          baseUrl: data.baseUrl,
          specContent: data.specContent,
          selectedOperations: data.selectedOperations,
          fixtures: data.fixtures,
          timeoutMs: data.timeoutMs,
        });

        return NextResponse.json(suiteResponse);
      } catch (runErr) {
        return NextResponse.json(
          {
            success: false,
            error: runErr instanceof Error ? runErr.message : "Contract testing failed",
          },
          { status: 400 }
        );
      }
    }

    return NextResponse.json({ success: false, error: "Unsupported action." }, { status: 400 });
  } catch (err) {
    console.error("Contract API error:", err);
    return NextResponse.json(
      {
        success: false,
        error: err instanceof Error ? err.message : "Internal server error during contract testing",
      },
      { status: 500 }
    );
  }
}
