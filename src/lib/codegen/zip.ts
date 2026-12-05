/**
 * ZIP bundler — takes an array of GeneratedFile objects and returns a Buffer.
 * Uses JSZip (server-side only, never executes generated code).
 */

import JSZip from "jszip";
import type { GeneratedFile } from "./express";

/**
 * Sanitise a generated path so it cannot escape the ZIP root.
 * Rejects absolute paths and directory traversal.
 */
function sanitisePath(p: string): string {
  const cleaned = p
    .replace(/\\/g, "/")                 // normalise separators
    .replace(/^\/+/, "")                 // strip leading slashes
    .split("/")
    .filter((part) => part !== ".." && part !== "." && part.length > 0)
    .join("/");

  if (!cleaned) throw new Error(`Invalid generated path: "${p}"`);
  return cleaned;
}

export async function buildZip(
  projectName: string,
  files: GeneratedFile[]
): Promise<Buffer> {
  const zip = new JSZip();

  // Top-level folder name derived from the project name
  const folderName = projectName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "") || "generated-api";

  for (const file of files) {
    const safePath = sanitisePath(file.path);
    zip.file(`${folderName}/${safePath}`, file.content);
  }

  const buffer = await zip.generateAsync({
    type: "nodebuffer",
    compression: "DEFLATE",
    compressionOptions: { level: 6 },
  });

  return buffer;
}
