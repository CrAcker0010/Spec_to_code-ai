import { z } from "zod";

/**
 * Strips markdown code blocks and attempts robust JSON parsing.
 */
export function cleanAndParseJson(text: string): unknown {
  if (!text || typeof text !== "string") {
    throw new Error("Empty or non-string response received from AI.");
  }

  let cleaned = text.trim();

  // Strip leading ```json or ```
  if (cleaned.startsWith("```")) {
    cleaned = cleaned.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
  }

  // If there is still markdown or trailing prose, find the first '{' and last '}'
  const firstBrace = cleaned.indexOf("{");
  const lastBrace = cleaned.lastIndexOf("}");
  if (firstBrace !== -1 && lastBrace !== -1 && lastBrace > firstBrace) {
    cleaned = cleaned.substring(firstBrace, lastBrace + 1);
  }

  try {
    return JSON.parse(cleaned);
  } catch (err) {
    throw new Error(
      `Failed to parse AI output as JSON: ${(err as Error).message}. Raw output snippet: "${text.slice(0, 150)}..."`
    );
  }
}

/**
 * Validates parsed data against a Zod schema with descriptive error formatting.
 */
export function validateWithSchema<T>(data: unknown, schema: z.ZodType<T>): T {
  const result = schema.safeParse(data);
  if (!result.success) {
    const issues = (result.error as any).issues || [];
    const errorDetails = issues
      .map((e: any) => `Path "${(e.path || []).join(".")}": ${e.message}`)
      .slice(0, 5)
      .join("; ");
    throw new Error(`AI response does not conform to required schema: ${errorDetails || result.error.message}`);
  }
  return result.data;
}
