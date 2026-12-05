/**
 * API Forge — Target API Connectivity Verifier
 *
 * Provides a dedicated pre-flight check before running functional or contract suites:
 * - Detects connection refusals (ECONNREFUSED) with a clear human-readable guidance:
 *   "Cannot connect to the target API. Check that the API server is running."
 * - Intercepts SSRF policy blocks before running suites
 * - Prevents repetitive connection errors across dozens of individual test cases
 * - Preserves exact technical error details for debugging
 */

import { executeSecureRequest } from "../tester/transport";
import type { ConnectivityCheckResult } from "./types";

export async function checkApiConnectivity(rawBaseUrl: string): Promise<ConnectivityCheckResult> {
  const timestamp = new Date().toISOString();
  const cleanBase = rawBaseUrl.trim().replace(/\/+$/, "");

  if (!cleanBase.startsWith("http://") && !cleanBase.startsWith("https://")) {
    return {
      reachable: false,
      friendlyMessage: "Base URL must start with http:// or https://",
      technicalDetails: `Invalid URL format: "${rawBaseUrl}"`,
      checkedAt: timestamp,
    };
  }

  const start = performance.now();

  try {
    // Attempt lightweight probing of root or health endpoint
    const response = await executeSecureRequest({
      method: "GET",
      url: cleanBase,
      timeoutMs: 3000,
      maxResponseSizeBytes: 256 * 1024,
    });

    const latencyMs = Math.round(performance.now() - start);

    return {
      reachable: true,
      statusCode: response.statusCode,
      latencyMs,
      checkedAt: timestamp,
    };
  } catch (err) {
    const latencyMs = Math.round(performance.now() - start);
    const rawError = err instanceof Error ? err.message : String(err);

    let friendlyMessage = "Cannot connect to the target API. Check that the API server is running.";
    if (rawError.includes("SSRF Block")) {
      friendlyMessage = "Security Policy Block: Outbound connection to this address is restricted.";
    } else if (rawError.includes("timed out")) {
      friendlyMessage = "Connection timed out. The target server took too long to respond.";
    } else if (rawError.includes("DNS resolution failed") || rawError.includes("ENOTFOUND")) {
      friendlyMessage = "Hostname resolution failed. Please verify the target domain or IP.";
    }

    return {
      reachable: false,
      latencyMs,
      error: rawError,
      friendlyMessage,
      technicalDetails: rawError,
      checkedAt: timestamp,
    };
  }
}
