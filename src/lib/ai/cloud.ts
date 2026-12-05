
export async function generateWithCloud(
  systemPrompt: string,
  userPrompt: string
): Promise<string> {
  const apiKey = process.env.CLOUD_AI_API_KEY;
  const model = process.env.CLOUD_AI_MODEL;
  const baseUrl = process.env.CLOUD_AI_BASE_URL;

  if (!apiKey || !model || !baseUrl) {
    throw new Error(
      "Cloud AI is not configured. Set CLOUD_AI_API_KEY, CLOUD_AI_MODEL and CLOUD_AI_BASE_URL."
    );
  }

  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(),
    120000
  );

  try {
    const response = await fetch(
      `${baseUrl.replace(/\/$/, "")}/chat/completions`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          temperature: 0.1,
          messages: [
            {
              role: "system",
              content: systemPrompt,
            },
            {
              role: "user",
              content: userPrompt,
            },
          ],
        }),
        signal: controller.signal,
        cache: "no-store",
      }
    );

    if (!response.ok) {
      throw new Error(
        `Cloud AI request failed (${response.status}).`
      );
    }

    const data = await response.json();
    const content = data?.choices?.[0]?.message?.content;

    if (typeof content !== "string" || !content.trim()) {
      throw new Error("Cloud AI returned an empty response.");
    }

    return content;
  } catch (error) {
    if (
      error instanceof Error &&
      error.name === "AbortError"
    ) {
      throw new Error("Cloud AI request timed out.");
    }

    throw error;
  } finally {
    clearTimeout(timeout);
  }
}
