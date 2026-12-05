/**
 * API Forge — Security Policy and SSRF Defense Layer
 *
 * Implements strict outbound network security:
 * - Scheme restrictions (http/https only)
 * - Credential stripping / rejection in URLs
 * - Comprehensive private/loopback/link-local/metadata IP classification
 * - DNS pre-resolution & rebinding checks
 * - Sensitive header sanitization and redaction
 * - Environment-controlled local testing gate
 */

import dns from "node:dns";
import { promisify } from "node:util";
import net from "node:net";

const dnsLookup = promisify(dns.lookup);

/**
 * Checks whether local network / localhost testing is explicitly authorized.
 * In production mode, local testing is strictly forbidden by default to prevent SSRF against host infrastructure.
 */
export function isLocalTestingAllowed(): boolean {
  if (process.env.NODE_ENV === "production") {
    // Only allow if explicit server-side override is configured
    return process.env.FORCE_ALLOW_LOCAL_TESTING === "true";
  }
  return process.env.ALLOW_LOCAL_TESTING === "true";
}

/**
 * Parses an IPv4 address string into a 32-bit unsigned number.
 */
function ipv4ToNumber(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) return null;
    num = (num << 8) + n;
  }
  return num >>> 0;
}

/**
 * Determines if an IPv4 address falls within a CIDR range.
 */
function isIpv4InCidr(ipNum: number, cidrIp: string, prefixLen: number): boolean {
  const cidrNum = ipv4ToNumber(cidrIp);
  if (cidrNum === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (cidrNum & mask);
}

/**
 * Checks whether an IPv4 address is in a restricted (private, loopback, link-local, multicast, etc.) range.
 */
export function isRestrictedIpv4(ip: string): boolean {
  const ipNum = ipv4ToNumber(ip);
  if (ipNum === null) return true; // Invalid format treated as restricted

  const restrictedRanges: [string, number][] = [
    ["0.0.0.0", 8],        // Broadcast / current network
    ["10.0.0.0", 8],       // Private RFC 1918
    ["100.64.0.0", 10],    // Carrier-Grade NAT RFC 6598
    ["127.0.0.0", 8],      // Loopback
    ["169.254.0.0", 16],   // Link-local / Cloud metadata (169.254.169.254)
    ["172.16.0.0", 12],    // Private RFC 1918
    ["192.0.0.0", 24],     // IETF Protocol Assignments
    ["192.0.2.0", 24],     // Documentation / Test Net 1
    ["192.168.0.0", 16],   // Private RFC 1918
    ["198.18.0.0", 15],    // Benchmark testing
    ["198.51.100.0", 24],  // Test Net 2
    ["203.0.113.0", 24],   // Test Net 3
    ["224.0.0.0", 4],      // Multicast
    ["240.0.0.0", 4],      // Reserved / Future use
    ["255.255.255.255", 32], // Limited broadcast
  ];

  for (const [cidrIp, prefix] of restrictedRanges) {
    if (isIpv4InCidr(ipNum, cidrIp, prefix)) {
      return true;
    }
  }

  return false;
}

/**
 * Checks whether an IPv6 address is in a restricted range.
 */
export function isRestrictedIpv6(ip: string): boolean {
  const normalized = ip.toLowerCase().trim();

  // Handle IPv4-mapped IPv6 address (::ffff:192.168.1.1 or ::ffff:c0a8:0101)
  if (normalized.startsWith("::ffff:") || normalized.startsWith("0:0:0:0:0:ffff:")) {
    const lastPart = normalized.split(":").pop();
    if (lastPart && lastPart.includes(".")) {
      return isRestrictedIpv4(lastPart);
    }
    return true; // Hex mapped form restricted
  }

  // Unspecified & Loopback
  if (normalized === "::" || normalized === "::1" || normalized === "0:0:0:0:0:0:0:1" || normalized === "0:0:0:0:0:0:0:0") {
    return true;
  }

  // Unique Local Address (ULA) fc00::/7 (covers fc00.. and fd00..)
  if (/^f[cd][0-9a-f]{2}:/i.test(normalized)) {
    return true;
  }

  // Link-Local unicast fe80::/10 (covers fe80.. through febf..)
  if (/^fe[89ab][0-9a-f]:/i.test(normalized)) {
    return true;
  }

  // Multicast ff00::/8
  if (/^ff[0-9a-f]{2}:/i.test(normalized)) {
    return true;
  }

  // Discard / Documentation
  if (normalized.startsWith("100::") || normalized.startsWith("2001:db8:")) {
    return true;
  }

  return false;
}

/**
 * Universal IP restriction check.
 */
export function isRestrictedIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) {
    return isRestrictedIpv4(ip);
  }
  if (version === 6) {
    return isRestrictedIpv6(ip);
  }
  return true; // Not a valid IP -> restricted
}

export interface UrlValidationResult {
  valid: boolean;
  error?: string;
  url?: URL;
  resolvedIp?: string;
}

/**
 * Validates a target URL against SSRF policy and performs DNS resolution checks.
 */
export async function validateTargetUrl(rawUrl: string): Promise<UrlValidationResult> {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { valid: false, error: "URL must be a non-empty string." };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, error: "Invalid URL format." };
  }

  // 1. Protocol check: only http: and https:
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { valid: false, error: `Protocol "${parsed.protocol}" is not allowed. Only HTTP and HTTPS are supported.` };
  }

  // 2. Reject embedded credentials (e.g. http://user:pass@host)
  if (parsed.username || parsed.password) {
    return { valid: false, error: "URLs containing embedded credentials (username/password) are rejected." };
  }

  const hostname = parsed.hostname.toLowerCase();

  // 3. Reject empty hostname
  if (!hostname) {
    return { valid: false, error: "Hostname cannot be empty." };
  }

  // 4. Check if local testing is allowed
  const allowLocal = isLocalTestingAllowed();

  // If local testing is allowed and the target is explicitly localhost/127.0.0.1
  const isLoopbackHostname = hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1";

  if (isLoopbackHostname) {
    if (!allowLocal) {
      return {
        valid: false,
        error: "Access to localhost and loopback addresses is disabled in public mode. Set ALLOW_LOCAL_TESTING=true in development to test local services.",
      };
    }
    return { valid: true, url: parsed, resolvedIp: "127.0.0.1" };
  }

  // If hostname is already a direct IP address
  const directIpType = net.isIP(hostname);
  if (directIpType !== 0) {
    if (isRestrictedIp(hostname)) {
      if (allowLocal && (hostname.startsWith("127.") || hostname === "::1")) {
        return { valid: true, url: parsed, resolvedIp: hostname };
      }
      return {
        valid: false,
        error: `Target IP address ${hostname} belongs to a restricted or private network.`,
      };
    }
    return { valid: true, url: parsed, resolvedIp: hostname };
  }

  // 5. DNS Resolution and Rebinding Protection
  try {
    const lookupResult = await dnsLookup(hostname, { all: true });
    if (!lookupResult || lookupResult.length === 0) {
      return { valid: false, error: `DNS resolution failed: unable to resolve hostname "${hostname}".` };
    }

    // Verify all resolved addresses
    for (const record of lookupResult) {
      if (isRestrictedIp(record.address)) {
        if (allowLocal && (record.address.startsWith("127.") || record.address === "::1")) {
          continue; // Permitted under local test mode
        }
        return {
          valid: false,
          error: `Security violation: Hostname "${hostname}" resolves to restricted IP ${record.address}. Access denied.`,
        };
      }
    }

    return { valid: true, url: parsed, resolvedIp: lookupResult[0].address };
  } catch (err) {
    return {
      valid: false,
      error: `DNS lookup failed for "${hostname}": ${err instanceof Error ? err.message : "Unknown DNS error"}`,
    };
  }
}

/**
 * Filter dangerous request headers that could interfere with HTTP transport or security.
 */
export function sanitizeRequestHeaders(headers: Record<string, string> = {}): Record<string, string> {
  const disallowed = new Set([
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length", // Managed automatically by transport
  ]);

  const clean: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    const lowerKey = key.toLowerCase().trim();
    if (!disallowed.has(lowerKey) && lowerKey.length > 0) {
      clean[key] = String(value);
    }
  }

  return clean;
}

/**
 * Redact sensitive headers for display in test logs and reports.
 */
export function redactSensitiveHeaders(headers: Record<string, string> = {}): Record<string, string> {
  const sensitiveNames = [
    "authorization",
    "x-api-key",
    "api-key",
    "token",
    "x-auth-token",
    "cookie",
    "set-cookie",
  ];

  const redacted: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (sensitiveNames.some((s) => lower.includes(s))) {
      if (lower === "authorization" && value.toLowerCase().startsWith("bearer ")) {
        redacted[key] = "Bearer [REDACTED]";
      } else {
        redacted[key] = "[REDACTED]";
      }
    } else {
      redacted[key] = value;
    }
  }

  return redacted;
}
