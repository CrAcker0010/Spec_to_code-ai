
const OLLAMA_URL =
  process.env.OLLAMA_BASE_URL || "http://127.0.0.1:11434";

const OLLAMA_MODEL =
  process.env.OLLAMA_MODEL || "qwen2.5-coder:3b";

export async function generateWithOllama(
  systemPrompt: string,
  userPrompt: string
): Promise<string> {
  const controller = new AbortController();

  const timeout = setTimeout(() => {
    controller.abort();
  }, 120000);

  try {
    const response = await fetch(
      `${OLLAMA_URL}/api/chat`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          model: OLLAMA_MODEL,
          stream: false,
          format: "json",
          options: {
            temperature: 0.1,
            num_predict: 2048,
          },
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
      const error = await response.text();

      throw new Error(
        `Ollama request failed (${response.status}): ${error.slice(0, 300)}`
      );
    }

    const data = await response.json();

    const content = data?.message?.content;

    if (typeof content !== "string" || !content.trim()) {
      throw new Error("Ollama returned an empty response.");
    }

    return content;
  } catch (error) {
    if (
      error instanceof Error &&
      error.name === "AbortError"
    ) {
      throw new Error(
        "Ollama timed out. Try a shorter API description."
      );
    }

    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

