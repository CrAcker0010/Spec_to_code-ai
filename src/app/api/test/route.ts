/**
 * POST /api/test
 *
 * API Testing Endpoint:
 * Accepts a single test or a suite of tests, executes them under strict
 * SSRF and resource bounds, and returns structured PASS/FAIL/ERROR/SKIPPED results.
 */

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { TestCaseSchema, TestSuiteRequestSchema } from "@/lib/tester/types";
import { runSingleTest, runTestSuite } from "@/lib/tester/runner";
import { checkApiConnectivity } from "@/lib/domains/connectivity";

const PingRequestSchema = z.object({
  action: z.literal("ping"),
  baseUrl: z.string().trim().min(1),
});

const SingleTestRequestSchema = z.object({
  baseUrl: z.string().trim().min(1),
  test: TestCaseSchema,
});

const CombinedRequestSchema = z.union([
  PingRequestSchema,
  TestSuiteRequestSchema,
  SingleTestRequestSchema,
]);

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const validation = CombinedRequestSchema.safeParse(body);

    if (!validation.success) {
      return NextResponse.json(
        {
          success: false,
          error: "Invalid test request payload.",
          details: validation.error.format(),
        },
        { status: 400 }
      );
    }

    const data = validation.data;

    // Pre-flight Connectivity Check
    if ("action" in data && data.action === "ping") {
      const pingResult = await checkApiConnectivity(data.baseUrl);
      return NextResponse.json(pingResult);
    }

    // Check if it's a single test or suite
    if ("test" in data) {
      const { result } = await runSingleTest(data.test, data.baseUrl);
      return NextResponse.json({
        success: result.status === "PASS",
        mode: "single",
        result,
      });
    }

    // Suite execution
    if ("tests" in data) {
      const suiteResponse = await runTestSuite(data);
      return NextResponse.json({
        ...suiteResponse,
        mode: "suite",
      });
    }

    return NextResponse.json(
      { success: false, error: "Unrecognized request structure" },
      { status: 400 }
    );
  } catch (error) {
    console.error("Test execution API error:", error);
    const message = error instanceof Error ? error.message : "Unknown test execution failure.";
    return NextResponse.json(
      {
        success: false,
        error: message,
      },
      { status: 500 }
    );
  }
}
