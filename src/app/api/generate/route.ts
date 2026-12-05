
import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { generateApiDefinition } from "@/lib/ai/provider";


const RequestSchema = z.object({
  requirements: z.string().trim().min(10).max(5000),
  provider: z.enum(["ollama", "cloud"]),
});

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();

    const validation = RequestSchema.safeParse(body);

    if (!validation.success) {
      return NextResponse.json(
        {
          success: false,
          error:
            "Provide at least 10 characters of requirements and a valid AI provider.",
        },
        { status: 400 }
      );
    }

    const { requirements, provider } =
      validation.data;

    const definition = await generateApiDefinition(
      requirements,
      provider
    );

    return NextResponse.json({
      success: true,
      provider,
      definition,
    });
  } catch (error) {
    console.error("API generation failed:", error);

    const message =
      error instanceof Error
        ? error.message
        : "Unknown generation error";

    return NextResponse.json(
      {
        success: false,
        error:
          process.env.NODE_ENV === "production"
            ? "API generation failed. Check the server configuration and logs."
            : message,
      },
      { status: 500 }
    );
  }
}
