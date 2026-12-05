/**
 * API Forge — Security Misconfiguration Signatures, Analyzers & Pure Helpers (Phase 3E-B)
 *
 * Provides pure analysis functions for:
 * 1. CORS Analysis (Origin reflection, wildcard + credentials, null origin, preflight)
 * 2. Security Headers Analysis (Context-aware evaluation based on content-type and environment)
 * 3. Cookie Security Analysis (Secure, HttpOnly, SameSite, session vs preference, redaction)
 * 4. Cache Security Analysis (Authenticated responses, public/private caching, Vary headers)
 * 5. Transport Security Analysis (HTTPS vs HTTP, credentials over unencrypted transport)
 * 6. Configuration Disclosure Analysis (Server banner, X-Powered-By, debug headers)
 * 7. Generic Check Planner (100% pure, no network dependencies, safe for React UI imports)
 */

import type {
  MisconfigCheckDomain,
  MisconfigOutcome,
  MisconfigSeverity,
  MisconfigConfidence,
  MisconfigSecurityFinding,
  MisconfigTargetEndpoint,
  PlannedMisconfigCheck,
  TargetOperationRef,
  DeploymentEnvironmentPolicy,
} from "./misconfig-types";

// ─────────────────────────────────────────────────────────────────────────────
// 1. COOKIE SECURITY ANALYZER & REDACTION
// ─────────────────────────────────────────────────────────────────────────────

export interface ParsedCookie {
  name: string;
  value: string;
  isSessionOrAuth: boolean;
  secure: boolean;
  httpOnly: boolean;
  sameSite?: "Strict" | "Lax" | "None" | string;
  domain?: string;
  path?: string;
  maxAge?: number;
  expires?: string;
  raw: string;
}

const AUTH_COOKIE_PATTERNS = [
  /session/i,
  /auth/i,
  /token/i,
  /jwt/i,
  /sid/i,
  /id_token/i,
  /access_token/i,
  /refresh_token/i,
  /user_session/i,
  /connect\.sid/i,
  /phpsessid/i,
  /jsessionid/i,
];

const PREFERENCE_COOKIE_PATTERNS = [
  /theme/i,
  /lang/i,
  /locale/i,
  /ui/i,
  /mode/i,
  /consent/i,
  /cookie_banner/i,
  /dismiss/i,
  /tz/i,
  /timezone/i,
];

export function isAuthOrSessionCookie(name: string): boolean {
  if (PREFERENCE_COOKIE_PATTERNS.some((p) => p.test(name))) return false;
  return AUTH_COOKIE_PATTERNS.some((p) => p.test(name));
}

export function parseSetCookieHeader(headerValue: string): ParsedCookie {
  const parts = headerValue.split(";").map((p) => p.trim());
  const [firstPart, ...attributes] = parts;
  const equalsIdx = firstPart.indexOf("=");
  const name = equalsIdx >= 0 ? firstPart.slice(0, equalsIdx).trim() : firstPart;
  const value = equalsIdx >= 0 ? firstPart.slice(equalsIdx + 1).trim() : "";

  const parsed: ParsedCookie = {
    name,
    value,
    isSessionOrAuth: isAuthOrSessionCookie(name),
    secure: false,
    httpOnly: false,
    raw: headerValue,
  };

  for (const attr of attributes) {
    const attrEquals = attr.indexOf("=");
    const attrName = (attrEquals >= 0 ? attr.slice(0, attrEquals) : attr).trim().toLowerCase();
    const attrVal = (attrEquals >= 0 ? attr.slice(attrEquals + 1) : "").trim();

    if (attrName === "secure") parsed.secure = true;
    else if (attrName === "httponly") parsed.httpOnly = true;
    else if (attrName === "samesite") {
      const lower = attrVal.toLowerCase();
      if (lower === "strict") parsed.sameSite = "Strict";
      else if (lower === "lax") parsed.sameSite = "Lax";
      else if (lower === "none") parsed.sameSite = "None";
      else parsed.sameSite = attrVal;
    } else if (attrName === "domain") parsed.domain = attrVal;
    else if (attrName === "path") parsed.path = attrVal;
    else if (attrName === "max-age") parsed.maxAge = parseInt(attrVal, 10);
    else if (attrName === "expires") parsed.expires = attrVal;
  }

  return parsed;
}

export function redactCookieValue(cookieHeader: string): string {
  const parsed = parseSetCookieHeader(cookieHeader);
  // Redact value while preserving name and all security flags
  const attrParts = cookieHeader.split(";").slice(1).map((s) => s.trim());
  return `${parsed.name}=[REDACTED]${attrParts.length > 0 ? "; " + attrParts.join("; ") : ""}`;
}

export function analyzeCookieSecurity(
  cookie: ParsedCookie,
  target: TargetOperationRef,
  isHttps: boolean,
  isProduction: boolean
): MisconfigSecurityFinding[] {
  const findings: MisconfigSecurityFinding[] = [];
  const safeRedacted = `${cookie.name}=[REDACTED]; flags=[Secure=${cookie.secure}, HttpOnly=${cookie.httpOnly}, SameSite=${cookie.sameSite || "None"}]`;

  // 1. Missing Secure flag
  if (!cookie.secure) {
    if (cookie.isSessionOrAuth) {
      findings.push({
        id: `cookie-no-secure-${target.operationId}-${cookie.name}`,
        checkId: `check-cookie-${target.operationId}`,
        securityDomain: "COOKIE_SECURITY",
        outcome: isProduction || isHttps ? "CONFIRMED_VULNERABILITY" : "SUSPICIOUS_INDICATOR",
        severity: isProduction || isHttps ? "HIGH" : "MEDIUM",
        confidence: "CONFIRMED",
        title: `Sensitive Cookie Missing Secure Attribute: '${cookie.name}'`,
        description: `Authentication/session cookie '${cookie.name}' was set without the 'Secure' attribute. The browser may transmit this session token over unencrypted HTTP connections.`,
        affectedOperation: target,
        affectedHeaderOrDirective: `Set-Cookie: ${cookie.name}`,
        evidence: {
          responseHeaders: { "set-cookie": safeRedacted },
          evidenceNotes: [`Cookie name: ${cookie.name}`, `isSessionOrAuth: true`, `Secure: false`],
        },
        remediation: `Add the 'Secure' attribute to the Set-Cookie header for cookie '${cookie.name}'.`,
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-614",
      });
    } else {
      findings.push({
        id: `cookie-pref-no-secure-${target.operationId}-${cookie.name}`,
        checkId: `check-cookie-${target.operationId}`,
        securityDomain: "COOKIE_SECURITY",
        outcome: "SECURITY_RECOMMENDATION",
        severity: "LOW",
        confidence: "HIGH",
        title: `Cookie Missing Secure Attribute: '${cookie.name}'`,
        description: `Non-sensitive preference/functional cookie '${cookie.name}' was set without the 'Secure' flag.`,
        affectedOperation: target,
        affectedHeaderOrDirective: `Set-Cookie: ${cookie.name}`,
        evidence: {
          responseHeaders: { "set-cookie": safeRedacted },
          evidenceNotes: [`Cookie name: ${cookie.name}`, `isSessionOrAuth: false`, `Secure: false`],
        },
        remediation: `Consider adding 'Secure' to all cookies when served over HTTPS.`,
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-614",
      });
    }
  }

  // 2. Missing HttpOnly flag on Session/Auth cookies
  if (!cookie.httpOnly && cookie.isSessionOrAuth) {
    findings.push({
      id: `cookie-no-httponly-${target.operationId}-${cookie.name}`,
      checkId: `check-cookie-${target.operationId}`,
      securityDomain: "COOKIE_SECURITY",
      outcome: "CONFIRMED_VULNERABILITY",
      severity: "HIGH",
      confidence: "CONFIRMED",
      title: `Authentication Cookie Missing HttpOnly Attribute: '${cookie.name}'`,
      description: `Authentication/session cookie '${cookie.name}' was set without 'HttpOnly'. Client-side JavaScript can read this cookie via document.cookie, exposing it to Cross-Site Scripting (XSS) theft.`,
      affectedOperation: target,
      affectedHeaderOrDirective: `Set-Cookie: ${cookie.name}`,
      evidence: {
        responseHeaders: { "set-cookie": safeRedacted },
        evidenceNotes: [`Cookie name: ${cookie.name}`, `isSessionOrAuth: true`, `HttpOnly: false`],
      },
      remediation: `Add the 'HttpOnly' attribute to Set-Cookie for '${cookie.name}' to prevent client script access.`,
      owaspCategory: "API8:2023 Security Misconfiguration",
      cweId: "CWE-1004",
    });
  }

  // 3. SameSite evaluation
  if (!cookie.sameSite) {
    findings.push({
      id: `cookie-no-samesite-${target.operationId}-${cookie.name}`,
      checkId: `check-cookie-${target.operationId}`,
      securityDomain: "COOKIE_SECURITY",
      outcome: cookie.isSessionOrAuth ? "SUSPICIOUS_INDICATOR" : "SECURITY_RECOMMENDATION",
      severity: cookie.isSessionOrAuth ? "MEDIUM" : "LOW",
      confidence: "HIGH",
      title: `Cookie Missing SameSite Attribute: '${cookie.name}'`,
      description: `Cookie '${cookie.name}' does not specify a 'SameSite' attribute. Default browser handling may permit cross-site request forgery (CSRF) transmissions.`,
      affectedOperation: target,
      affectedHeaderOrDirective: `Set-Cookie: ${cookie.name}`,
      evidence: {
        responseHeaders: { "set-cookie": safeRedacted },
        evidenceNotes: [`Cookie name: ${cookie.name}`, `SameSite: undefined`],
      },
      remediation: `Explicitly set 'SameSite=Lax' or 'SameSite=Strict' on '${cookie.name}'.`,
      owaspCategory: "API8:2023 Security Misconfiguration",
      cweId: "CWE-1275",
    });
  } else if (cookie.sameSite === "None" && !cookie.secure) {
    findings.push({
      id: `cookie-samesite-none-insecure-${target.operationId}-${cookie.name}`,
      checkId: `check-cookie-${target.operationId}`,
      securityDomain: "COOKIE_SECURITY",
      outcome: "CONFIRMED_VULNERABILITY",
      severity: "HIGH",
      confidence: "CONFIRMED",
      title: `Invalid SameSite=None without Secure: '${cookie.name}'`,
      description: `Cookie '${cookie.name}' has 'SameSite=None' but lacks the 'Secure' attribute. Modern browsers will reject this cookie, or it may be intercepted over unencrypted channels.`,
      affectedOperation: target,
      affectedHeaderOrDirective: `Set-Cookie: ${cookie.name}`,
      evidence: {
        responseHeaders: { "set-cookie": safeRedacted },
        evidenceNotes: [`SameSite: None`, `Secure: false`],
      },
      remediation: `When using 'SameSite=None', the 'Secure' attribute is mandatory.`,
      owaspCategory: "API8:2023 Security Misconfiguration",
      cweId: "CWE-1275",
    });
  }

  return findings;
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. CORS SECURITY ANALYZER
// ─────────────────────────────────────────────────────────────────────────────

export interface CorsEvaluationInput {
  target: TargetOperationRef;
  probeOrigin: string;
  responseHeaders: Record<string, string>;
  authRequired?: boolean;
  isPublicApi?: boolean;
  expectedAllowedOrigins?: string[];
}

export function analyzeCorsResponse(input: CorsEvaluationInput): MisconfigSecurityFinding[] {
  const { target, probeOrigin, responseHeaders, authRequired, isPublicApi, expectedAllowedOrigins } = input;
  const findings: MisconfigSecurityFinding[] = [];

  const acao = responseHeaders["access-control-allow-origin"]?.trim();
  const acac = responseHeaders["access-control-allow-credentials"]?.trim().toLowerCase();
  const acam = responseHeaders["access-control-allow-methods"]?.trim();
  const acah = responseHeaders["access-control-allow-headers"]?.trim();

  if (!acao) {
    return findings; // No CORS headers returned; standard browser same-origin policy applies
  }

  const allowsCredentials = acac === "true";
  const isWildcard = acao === "*";
  const reflectsProbeOrigin = acao.toLowerCase() === probeOrigin.toLowerCase();
  const isNullOrigin = probeOrigin.toLowerCase() === "null" && acao.toLowerCase() === "null";

  // Case A: Reflected arbitrary untrusted origin WITH credentials = Critical confirmed vulnerability
  if (reflectsProbeOrigin && allowsCredentials && !expectedAllowedOrigins?.includes(probeOrigin)) {
    findings.push({
      id: `cors-reflected-credentials-${target.operationId}`,
      checkId: `check-cors-${target.operationId}`,
      securityDomain: "CORS_CONFIGURATION",
      outcome: "CONFIRMED_VULNERABILITY",
      severity: "CRITICAL",
      confidence: "CONFIRMED",
      title: "Arbitrary Origin Reflection with Credentialed CORS Access",
      description: `The API dynamically reflected the untrusted origin '${probeOrigin}' in 'Access-Control-Allow-Origin' while also enabling 'Access-Control-Allow-Credentials: true'. Any attacker site can make authenticated cross-origin requests and read sensitive responses.`,
      affectedOperation: target,
      affectedHeaderOrDirective: "Access-Control-Allow-Origin, Access-Control-Allow-Credentials",
      evidence: {
        requestHeaders: { Origin: probeOrigin },
        responseHeaders: {
          "access-control-allow-origin": acao,
          "access-control-allow-credentials": acac || "missing",
        },
        evidenceNotes: [
          `Probe Origin: ${probeOrigin}`,
          `Reflected ACAO: ${acao}`,
          `ACAC: ${acac}`,
          `Auth Required: ${authRequired}`,
        ],
      },
      remediation: `Do not dynamically reflect the request 'Origin' header. Maintain a strict whitelist of trusted domains and never allow arbitrary origins when credentials are supported.`,
      owaspCategory: "API8:2023 Security Misconfiguration",
      cweId: "CWE-942",
    });
    return findings;
  }

  // Case B: Null origin handling with credentials
  if (isNullOrigin && allowsCredentials) {
    findings.push({
      id: `cors-null-origin-credentials-${target.operationId}`,
      checkId: `check-cors-${target.operationId}`,
      securityDomain: "CORS_CONFIGURATION",
      outcome: "CONFIRMED_VULNERABILITY",
      severity: "HIGH",
      confidence: "CONFIRMED",
      title: "CORS Null Origin Allowed with Credentials",
      description: `The API permits 'Origin: null' with 'Access-Control-Allow-Credentials: true'. Attackers can trigger requests from sandboxed iframes (data: URIs) and steal authenticated data.`,
      affectedOperation: target,
      affectedHeaderOrDirective: "Access-Control-Allow-Origin: null",
      evidence: {
        requestHeaders: { Origin: "null" },
        responseHeaders: {
          "access-control-allow-origin": acao,
          "access-control-allow-credentials": acac || "missing",
        },
        evidenceNotes: ["Origin 'null' accepted with credentials"],
      },
      remediation: `Never include 'null' in the allowed CORS origins list.`,
      owaspCategory: "API8:2023 Security Misconfiguration",
      cweId: "CWE-942",
    });
    return findings;
  }

  // Case C: Wildcard ACAO
  if (isWildcard) {
    if (allowsCredentials) {
      // Note: Browsers reject ACAO: * with ACAC: true, but server misconfiguration is still severe
      findings.push({
        id: `cors-wildcard-credentials-${target.operationId}`,
        checkId: `check-cors-${target.operationId}`,
        securityDomain: "CORS_CONFIGURATION",
        outcome: "SUSPICIOUS_INDICATOR",
        severity: "HIGH",
        confidence: "CONFIRMED",
        title: "Invalid CORS Configuration: Wildcard Origin with Credentials",
        description: `Server responded with 'Access-Control-Allow-Origin: *' alongside 'Access-Control-Allow-Credentials: true'. Modern browsers reject this combination, but it demonstrates misconfigured CORS logic.`,
        affectedOperation: target,
        affectedHeaderOrDirective: "Access-Control-Allow-Origin, Access-Control-Allow-Credentials",
        evidence: {
          responseHeaders: {
            "access-control-allow-origin": acao,
            "access-control-allow-credentials": acac || "missing",
          },
        },
        remediation: `If credentials are required, specify explicit trusted origins instead of wildcard '*'.`,
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-942",
      });
    } else if (authRequired) {
      findings.push({
        id: `cors-wildcard-auth-${target.operationId}`,
        checkId: `check-cors-${target.operationId}`,
        securityDomain: "CORS_CONFIGURATION",
        outcome: "SUSPICIOUS_INDICATOR",
        severity: "MEDIUM",
        confidence: "HIGH",
        title: "Wildcard CORS on Authenticated Endpoint",
        description: `Authenticated operation '${target.method} ${target.path}' permits wildcard cross-origin access ('*'). Although uncredentialed, this allows any website to probe the endpoint.`,
        affectedOperation: target,
        affectedHeaderOrDirective: "Access-Control-Allow-Origin: *",
        evidence: {
          responseHeaders: { "access-control-allow-origin": acao },
          evidenceNotes: [`Operation requires authentication: true`, `ACAO: *`],
        },
        remediation: `Restrict allowed origins to trusted domains for sensitive or authenticated endpoints.`,
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-942",
      });
    } else if (isPublicApi) {
      // Legitimately public API: ACAO: * is standard and safe
      findings.push({
        id: `cors-public-safe-${target.operationId}`,
        checkId: `check-cors-${target.operationId}`,
        securityDomain: "CORS_CONFIGURATION",
        outcome: "NO_VULNERABILITY_OBSERVED",
        severity: "INFO",
        confidence: "CONFIRMED",
        title: "Permissible Public CORS Configuration",
        description: `Public endpoint correctly serves 'Access-Control-Allow-Origin: *' without credentials. This is standard and expected for public API access.`,
        affectedOperation: target,
        evidence: {
          responseHeaders: { "access-control-allow-origin": acao },
        },
        remediation: "No remediation required for public unauthenticated endpoints.",
        owaspCategory: "API8:2023 Security Misconfiguration",
      });
    }
  }

  // Case D: Arbitrary origin reflection without credentials
  if (reflectsProbeOrigin && !allowsCredentials && !expectedAllowedOrigins?.includes(probeOrigin) && !isPublicApi) {
    findings.push({
      id: `cors-untrusted-reflection-${target.operationId}`,
      checkId: `check-cors-${target.operationId}`,
      securityDomain: "CORS_CONFIGURATION",
      outcome: "SUSPICIOUS_INDICATOR",
      severity: "LOW",
      confidence: "MEDIUM",
      title: "Untrusted Origin Reflected in CORS Policy",
      description: `The API echoed untrusted origin '${probeOrigin}' in 'Access-Control-Allow-Origin'. While credentials are not allowed, arbitrary origin reflection indicates an unvalidated CORS policy.`,
      affectedOperation: target,
      affectedHeaderOrDirective: "Access-Control-Allow-Origin",
      evidence: {
        requestHeaders: { Origin: probeOrigin },
        responseHeaders: { "access-control-allow-origin": acao },
      },
      remediation: `Validate incoming Origin headers against an explicit domain whitelist.`,
      owaspCategory: "API8:2023 Security Misconfiguration",
      cweId: "CWE-942",
    });
  }

  return findings;
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. HTTP SECURITY HEADERS ANALYZER
// ─────────────────────────────────────────────────────────────────────────────

export interface HeaderAnalysisInput {
  target: TargetOperationRef;
  statusCode: number;
  responseHeaders: Record<string, string>;
  contentType?: string;
  isHttps: boolean;
  isProduction: boolean;
}

export function analyzeSecurityHeaders(input: HeaderAnalysisInput): MisconfigSecurityFinding[] {
  const { target, responseHeaders, contentType, isHttps, isProduction } = input;
  const findings: MisconfigSecurityFinding[] = [];
  const isJson = contentType?.toLowerCase().includes("application/json") ?? false;
  const isHtml = contentType?.toLowerCase().includes("text/html") ?? false;

  const hsts = responseHeaders["strict-transport-security"];
  const xcto = responseHeaders["x-content-type-options"];
  const xfo = responseHeaders["x-frame-options"];
  const csp = responseHeaders["content-security-policy"];
  const referrerPolicy = responseHeaders["referrer-policy"];
  const permissionsPolicy = responseHeaders["permissions-policy"];

  // 1. Strict-Transport-Security (HSTS)
  if (!hsts) {
    if (isHttps && isProduction) {
      findings.push({
        id: `header-missing-hsts-${target.operationId}`,
        checkId: `check-headers-${target.operationId}`,
        securityDomain: "SECURITY_HEADERS",
        outcome: "SUSPICIOUS_INDICATOR",
        severity: "MEDIUM",
        confidence: "CONFIRMED",
        title: "Missing Strict-Transport-Security (HSTS) Header in Production HTTPS",
        description: `HTTPS response does not declare 'Strict-Transport-Security'. Browsers may attempt initial insecure HTTP connections before redirecting.`,
        affectedOperation: target,
        affectedHeaderOrDirective: "Strict-Transport-Security",
        evidence: {
          responseHeaders: { "strict-transport-security": "missing" },
          evidenceNotes: [`isHttps: true`, `isProduction: true`],
        },
        remediation: `Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to all HTTPS responses.`,
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-523",
      });
    } else {
      findings.push({
        id: `header-hsts-dev-${target.operationId}`,
        checkId: `check-headers-${target.operationId}`,
        securityDomain: "SECURITY_HEADERS",
        outcome: "NOT_APPLICABLE",
        severity: "INFO",
        confidence: "HIGH",
        title: "HSTS Not Enforced in Local / HTTP Environment",
        description: "HSTS is not applicable on local development HTTP endpoints.",
        affectedOperation: target,
        affectedHeaderOrDirective: "Strict-Transport-Security",
        evidence: {
          evidenceNotes: [`isHttps: ${isHttps}`, `isProduction: ${isProduction}`],
        },
        remediation: "Ensure HSTS is configured in production deployment.",
        owaspCategory: "API8:2023 Security Misconfiguration",
      });
    }
  }

  // 2. X-Content-Type-Options: nosniff
  if (!xcto || !xcto.toLowerCase().includes("nosniff")) {
    findings.push({
      id: `header-missing-nosniff-${target.operationId}`,
      checkId: `check-headers-${target.operationId}`,
      securityDomain: "SECURITY_HEADERS",
      outcome: isJson ? "SECURITY_RECOMMENDATION" : "SUSPICIOUS_INDICATOR",
      severity: isJson ? "LOW" : "MEDIUM",
      confidence: "CONFIRMED",
      title: "Missing X-Content-Type-Options: nosniff",
      description: `Response is missing 'X-Content-Type-Options: nosniff'. Without this header, legacy browsers may attempt MIME-sniffing, potentially executing untrusted payloads as scripts.`,
      affectedOperation: target,
      affectedHeaderOrDirective: "X-Content-Type-Options",
      evidence: {
        responseHeaders: { "x-content-type-options": xcto || "missing" },
        evidenceNotes: [`Content-Type: ${contentType || "none"}`],
      },
      remediation: "Set 'X-Content-Type-Options: nosniff' on all API responses.",
      owaspCategory: "API8:2023 Security Misconfiguration",
      cweId: "CWE-693",
    });
  }

  // 3. X-Frame-Options / Frame Ancestors (Context-aware: HTML vs JSON)
  if (!xfo && (!csp || !csp.includes("frame-ancestors"))) {
    if (isHtml) {
      findings.push({
        id: `header-missing-xfo-html-${target.operationId}`,
        checkId: `check-headers-${target.operationId}`,
        securityDomain: "SECURITY_HEADERS",
        outcome: "SUSPICIOUS_INDICATOR",
        severity: "MEDIUM",
        confidence: "HIGH",
        title: "Missing Clickjacking Protection on HTML Endpoint",
        description: `HTML endpoint does not specify 'X-Frame-Options' or 'frame-ancestors' in CSP. This page could be embedded in malicious iframes for clickjacking attacks.`,
        affectedOperation: target,
        affectedHeaderOrDirective: "X-Frame-Options",
        evidence: {
          responseHeaders: { "x-frame-options": "missing", "content-type": contentType || "" },
        },
        remediation: "Set 'X-Frame-Options: DENY' or CSP 'frame-ancestors 'none''.",
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-1021",
      });
    } else if (isJson) {
      findings.push({
        id: `header-xfo-json-info-${target.operationId}`,
        checkId: `check-headers-${target.operationId}`,
        securityDomain: "SECURITY_HEADERS",
        outcome: "SECURITY_RECOMMENDATION",
        severity: "INFO",
        confidence: "HIGH",
        title: "Browser Frame Protection Not Present on JSON API",
        description: "X-Frame-Options is omitted on a JSON-only API. Browsers do not render JSON documents as framed web pages, so clickjacking is not directly exploitable.",
        affectedOperation: target,
        affectedHeaderOrDirective: "X-Frame-Options",
        evidence: {
          responseHeaders: { "content-type": contentType || "application/json" },
        },
        remediation: "No critical action required for JSON responses; recommended for defence-in-depth.",
        owaspCategory: "API8:2023 Security Misconfiguration",
      });
    }
  }

  // 4. Content-Security-Policy (CSP)
  if (!csp && isHtml) {
    findings.push({
      id: `header-missing-csp-html-${target.operationId}`,
      checkId: `check-headers-${target.operationId}`,
      securityDomain: "SECURITY_HEADERS",
      outcome: "SECURITY_RECOMMENDATION",
      severity: "MEDIUM",
      confidence: "HIGH",
      title: "Missing Content-Security-Policy on HTML Response",
      description: "HTML content served without a Content-Security-Policy header.",
      affectedOperation: target,
      affectedHeaderOrDirective: "Content-Security-Policy",
      evidence: { responseHeaders: { "content-security-policy": "missing" } },
      remediation: "Deploy a robust Content-Security-Policy header restricting script and resource sources.",
      owaspCategory: "API8:2023 Security Misconfiguration",
      cweId: "CWE-693",
    });
  }

  return findings;
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. CACHE SECURITY ANALYZER
// ─────────────────────────────────────────────────────────────────────────────

export interface CacheAnalysisInput {
  target: TargetOperationRef;
  responseHeaders: Record<string, string>;
  authRequired?: boolean;
  hasSensitivePayload?: boolean;
}

export function analyzeCacheSecurity(input: CacheAnalysisInput): MisconfigSecurityFinding[] {
  const { target, responseHeaders, authRequired, hasSensitivePayload } = input;
  const findings: MisconfigSecurityFinding[] = [];

  const cc = responseHeaders["cache-control"]?.toLowerCase() || "";
  const pragma = responseHeaders["pragma"]?.toLowerCase() || "";
  const vary = responseHeaders["vary"]?.toLowerCase() || "";

  const isNoStore = cc.includes("no-store");
  const isNoCache = cc.includes("no-cache");
  const isPrivate = cc.includes("private");
  const isPublic = cc.includes("public");
  const hasMaxAge = /max-age=\d+/.test(cc);

  // Authenticated or sensitive response caching check
  if (authRequired || hasSensitivePayload) {
    if (isPublic || (hasMaxAge && !isPrivate && !isNoStore)) {
      findings.push({
        id: `cache-authenticated-public-${target.operationId}`,
        checkId: `check-cache-${target.operationId}`,
        securityDomain: "CACHE_CONTROL",
        outcome: "CONFIRMED_VULNERABILITY",
        severity: "HIGH",
        confidence: "CONFIRMED",
        title: "Authenticated Sensitive API Response Permitted in Public Cache",
        description: `Operation '${target.method} ${target.path}' requires authentication but returned 'Cache-Control: ${cc || "public"}'. Shared intermediary caches and CDNs may store sensitive user data and serve it to other users.`,
        affectedOperation: target,
        affectedHeaderOrDirective: "Cache-Control",
        evidence: {
          responseHeaders: { "cache-control": cc, vary: vary || "none" },
          evidenceNotes: [
            `Auth required: ${authRequired}`,
            `Cache-Control: ${cc}`,
            `Vary header: ${vary || "missing"}`,
          ],
        },
        remediation: `Set 'Cache-Control: no-store, no-cache, private' on all authenticated and user-specific API endpoints.`,
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-525",
      });
      return findings;
    }

    if (!isNoStore && !isPrivate) {
      findings.push({
        id: `cache-missing-nostore-${target.operationId}`,
        checkId: `check-cache-${target.operationId}`,
        securityDomain: "CACHE_CONTROL",
        outcome: "SECURITY_RECOMMENDATION",
        severity: "LOW",
        confidence: "HIGH",
        title: "Authenticated Endpoint Missing 'no-store' Directive",
        description: `Authenticated response is missing explicit 'Cache-Control: no-store'. To ensure browser and proxy cache boundaries, sensitive responses should explicitly disallow caching.`,
        affectedOperation: target,
        affectedHeaderOrDirective: "Cache-Control",
        evidence: {
          responseHeaders: { "cache-control": cc || "none" },
        },
        remediation: "Include 'no-store' in the Cache-Control response header.",
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-525",
      });
    }

    // Check Vary header if cached as private
    if (isPrivate && hasMaxAge && !vary.includes("authorization") && !vary.includes("cookie")) {
      findings.push({
        id: `cache-private-missing-vary-${target.operationId}`,
        checkId: `check-cache-${target.operationId}`,
        securityDomain: "CACHE_CONTROL",
        outcome: "SUSPICIOUS_INDICATOR",
        severity: "LOW",
        confidence: "MEDIUM",
        title: "Cached Private Response Missing Vary Header for Auth",
        description: `Response is cached with 'private' but lacks 'Vary: Authorization, Cookie'. Caches may fail to distinguish between different user identities.`,
        affectedOperation: target,
        affectedHeaderOrDirective: "Vary",
        evidence: {
          responseHeaders: { "cache-control": cc, vary: vary || "none" },
        },
        remediation: "Add 'Vary: Authorization' or 'Vary: Cookie' when caching user-dependent responses.",
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-525",
      });
    }
  } else {
    // Public non-sensitive endpoint: public caching is normal and desirable
    if (isPublic || hasMaxAge) {
      findings.push({
        id: `cache-public-ok-${target.operationId}`,
        checkId: `check-cache-${target.operationId}`,
        securityDomain: "CACHE_CONTROL",
        outcome: "NO_VULNERABILITY_OBSERVED",
        severity: "INFO",
        confidence: "CONFIRMED",
        title: "Standard Public Cache Policy",
        description: `Public endpoint cleanly declares cache policies ('${cc}'). No sensitive authentication information was exposed.`,
        affectedOperation: target,
        evidence: {
          responseHeaders: { "cache-control": cc },
        },
        remediation: "No remediation required.",
        owaspCategory: "API8:2023 Security Misconfiguration",
      });
    }
  }

  return findings;
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. APPLICATION CONFIGURATION & DEBUG DISCLOSURE ANALYZER
// ─────────────────────────────────────────────────────────────────────────────

export interface ConfigDisclosureInput {
  target: TargetOperationRef;
  statusCode: number;
  responseHeaders: Record<string, string>;
  responseBodyStr: string;
}

const FRAMEWORK_VERSION_REGEX = /\b(express|apache|nginx|php|django|rails|spring|iis|asp\.net)[\/\s](\d+\.[\d\w.-]+)/i;
const STACK_TRACE_PATTERNS = [
  /\bat\s+[\w$.]+\s+\([^)]+:\d+:\d+\)/, // Node.js stack trace
  /\bat\s+[\w$.]+\s+\([^)]+\.js:\d+\)/,
  /Traceback \(most recent call last\):/i, // Python
  /\bException in thread "[^"]+"\s+java\./i, // Java
  /\bFatal error:.*\bon line \d+/i, // PHP
  /\b[A-Z][a-zA-Z0-9]+Error:.*\n\s+at\s+/, // Generic JS Error
];

export function analyzeConfigurationDisclosure(input: ConfigDisclosureInput): MisconfigSecurityFinding[] {
  const { target, statusCode, responseHeaders, responseBodyStr } = input;
  const findings: MisconfigSecurityFinding[] = [];

  const serverHeader = responseHeaders["server"]?.trim();
  const xPoweredBy = responseHeaders["x-powered-by"]?.trim();

  // 1. Server banner with version disclosure
  if (serverHeader) {
    const versionMatch = FRAMEWORK_VERSION_REGEX.exec(serverHeader);
    if (versionMatch) {
      findings.push({
        id: `disc-server-version-${target.operationId}`,
        checkId: `check-config-disc-${target.operationId}`,
        securityDomain: "CONFIGURATION_DISCLOSURE",
        outcome: "SUSPICIOUS_INDICATOR",
        severity: "LOW",
        confidence: "CONFIRMED",
        title: `Detailed Server Software Version Disclosure: '${serverHeader}'`,
        description: `Server header reveals precise software and version information ('${serverHeader}'). Attackers can use this to target version-specific CVE vulnerabilities.`,
        affectedOperation: target,
        affectedHeaderOrDirective: "Server",
        evidence: {
          responseHeaders: { server: serverHeader },
          evidenceNotes: [`Disclosed software: ${versionMatch[1]} version ${versionMatch[2]}`],
        },
        remediation: "Configure the web server or reverse proxy to suppress software banners or emit generic names.",
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-200",
      });
    }
  }

  // 2. X-Powered-By Header
  if (xPoweredBy) {
    findings.push({
      id: `disc-x-powered-by-${target.operationId}`,
      checkId: `check-config-disc-${target.operationId}`,
      securityDomain: "CONFIGURATION_DISCLOSURE",
      outcome: "SECURITY_RECOMMENDATION",
      severity: "LOW",
      confidence: "CONFIRMED",
      title: `Framework Identity Leaked in X-Powered-By: '${xPoweredBy}'`,
      description: `Response header 'X-Powered-By: ${xPoweredBy}' exposes the backend technology stack to external clients.`,
      affectedOperation: target,
      affectedHeaderOrDirective: "X-Powered-By",
      evidence: {
        responseHeaders: { "x-powered-by": xPoweredBy },
      },
      remediation: "Disable X-Powered-By header (e.g. in Express: app.disable('x-powered-by')).",
      owaspCategory: "API8:2023 Security Misconfiguration",
      cweId: "CWE-200",
    });
  }

  // 3. Stack trace / verbose internal error disclosure in body
  if (statusCode >= 400 && responseBodyStr) {
    for (const pattern of STACK_TRACE_PATTERNS) {
      if (pattern.test(responseBodyStr)) {
        findings.push({
          id: `disc-stack-trace-${target.operationId}`,
          checkId: `check-config-disc-${target.operationId}`,
          securityDomain: "CONFIGURATION_DISCLOSURE",
          outcome: "CONFIRMED_VULNERABILITY",
          severity: "HIGH",
          confidence: "CONFIRMED",
          title: "Verbose Stack Trace and Internal Diagnostic Disclosure",
          description: `HTTP ${statusCode} error response contains an unhandled application stack trace or internal source code path.`,
          affectedOperation: target,
          evidence: {
            responseStatus: statusCode,
            responseSnippet: responseBodyStr.slice(0, 300),
            evidenceNotes: ["Matches internal call stack pattern"],
          },
          remediation: "Implement a global error handler that returns standardized, sanitized error payloads in production.",
          owaspCategory: "API8:2023 Security Misconfiguration",
          cweId: "CWE-209",
        });
        break;
      }
    }
  }

  return findings;
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. TRANSPORT & HTTPS SECURITY ANALYZER
// ─────────────────────────────────────────────────────────────────────────────

export interface TransportAnalysisInput {
  target: TargetOperationRef;
  targetUrl: string;
  hasAuthHeader: boolean;
  isProduction: boolean;
}

export function analyzeTransportSecurity(input: TransportAnalysisInput): MisconfigSecurityFinding[] {
  const { target, targetUrl, hasAuthHeader, isProduction } = input;
  const findings: MisconfigSecurityFinding[] = [];

  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return findings;
  }

  const isHttps = parsed.protocol === "https:";
  const isLoopback =
    parsed.hostname === "localhost" ||
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "::1";

  // Insecure plain HTTP transport of credentials
  if (!isHttps && hasAuthHeader) {
    if (!isLoopback || isProduction) {
      findings.push({
        id: `transport-unencrypted-auth-${target.operationId}`,
        checkId: `check-transport-${target.operationId}`,
        securityDomain: "TRANSPORT_SECURITY",
        outcome: "CONFIRMED_VULNERABILITY",
        severity: "CRITICAL",
        confidence: "CONFIRMED",
        title: "Transmission of Sensitive Credentials over Unencrypted HTTP",
        description: `Operation '${target.method} ${target.path}' transmitted authentication credentials over plain HTTP ('${targetUrl}'). Network eavesdroppers can capture credentials in cleartext.`,
        affectedOperation: target,
        evidence: {
          requestMethod: target.method,
          requestUrl: targetUrl,
          evidenceNotes: [
            `Protocol: ${parsed.protocol}`,
            `Hostname: ${parsed.hostname}`,
            `Credentials transmitted: true`,
          ],
        },
        remediation: "Require HTTPS for all endpoints accepting authentication credentials. Enforce HTTP-to-HTTPS redirection.",
        owaspCategory: "API8:2023 Security Misconfiguration",
        cweId: "CWE-319",
      });
    } else {
      findings.push({
        id: `transport-dev-http-${target.operationId}`,
        checkId: `check-transport-${target.operationId}`,
        securityDomain: "TRANSPORT_SECURITY",
        outcome: "SECURITY_RECOMMENDATION",
        severity: "INFO",
        confidence: "HIGH",
        title: "Local Development Endpoint Running Plain HTTP",
        description: `Endpoint is running on unencrypted loopback HTTP ('${parsed.hostname}'). Ensure HTTPS is strictly enforced in staging and production deployments.`,
        affectedOperation: target,
        evidence: {
          requestUrl: targetUrl,
          evidenceNotes: ["Local loopback development execution"],
        },
        remediation: "Enforce TLS in non-local environments.",
        owaspCategory: "API8:2023 Security Misconfiguration",
      });
    }
  }

  return findings;
}

// ─────────────────────────────────────────────────────────────────────────────
// 7. GENERIC CHECK PLANNER (100% PURE, NO NETWORK CALLS)
// ─────────────────────────────────────────────────────────────────────────────

export function generatePlannedMisconfigChecks(
  targets: MisconfigTargetEndpoint[],
  enabledDomains?: MisconfigCheckDomain[],
  environmentPolicy?: DeploymentEnvironmentPolicy
): PlannedMisconfigCheck[] {
  const plans: PlannedMisconfigCheck[] = [];
  const domains = new Set<MisconfigCheckDomain>(
    enabledDomains || [
      "CORS_CONFIGURATION",
      "SECURITY_HEADERS",
      "COOKIE_SECURITY",
      "CACHE_CONTROL",
      "TRANSPORT_SECURITY",
      "CONFIGURATION_DISCLOSURE",
    ]
  );

  for (const target of targets) {
    const opRef: TargetOperationRef = {
      operationId: target.operationId,
      method: target.method,
      path: target.path,
    };

    // 1. CORS Check Plan
    if (domains.has("CORS_CONFIGURATION")) {
      plans.push({
        id: `plan-misconfig-cors-${target.operationId}`,
        securityDomain: "CORS_CONFIGURATION",
        targetOperation: opRef,
        generationReason: `Validates CORS headers against untrusted synthetic origins, wildcard origin permissions, and credentialed reflection on ${target.method} ${target.path}.`,
        requiredConfiguration: [],
        readinessStatus: "READY",
        expectedSecurityBehavior: "CORS policy must not reflect arbitrary unvalidated origins with credentials or accept null origin with credentials.",
      });
    }

    // 2. Security Headers Check Plan
    if (domains.has("SECURITY_HEADERS")) {
      plans.push({
        id: `plan-misconfig-headers-${target.operationId}`,
        securityDomain: "SECURITY_HEADERS",
        targetOperation: opRef,
        generationReason: `Evaluates presence and configuration of HSTS, X-Content-Type-Options, CSP, and X-Frame-Options according to content type and environment on ${target.method} ${target.path}.`,
        requiredConfiguration: [],
        readinessStatus: "READY",
        expectedSecurityBehavior: "API responses should return 'X-Content-Type-Options: nosniff' and enforce HSTS in production HTTPS.",
      });
    }

    // 3. Cookie Security Check Plan
    if (domains.has("COOKIE_SECURITY")) {
      plans.push({
        id: `plan-misconfig-cookie-${target.operationId}`,
        securityDomain: "COOKIE_SECURITY",
        targetOperation: opRef,
        generationReason: `Inspects any Set-Cookie headers returned by ${target.method} ${target.path} to verify Secure, HttpOnly, and SameSite attributes for session vs preference cookies.`,
        requiredConfiguration: [],
        readinessStatus: "READY",
        expectedSecurityBehavior: "Authentication cookies must include Secure, HttpOnly, and SameSite attributes.",
      });
    }

    // 4. Cache Control Check Plan
    if (domains.has("CACHE_CONTROL")) {
      const hasAuth = Boolean(target.authRequired);
      plans.push({
        id: `plan-misconfig-cache-${target.operationId}`,
        securityDomain: "CACHE_CONTROL",
        targetOperation: opRef,
        generationReason: `Inspects Cache-Control directives on ${target.method} ${target.path} to ensure authenticated responses are not cached in public/shared proxies.`,
        requiredConfiguration: [],
        readinessStatus: "READY",
        expectedSecurityBehavior: hasAuth
          ? "Authenticated responses must set 'Cache-Control: no-store, private' and appropriate Vary headers."
          : "Public cache directives are permitted without exposing sensitive data.",
      });
    }

    // 5. Configuration Disclosure Check Plan
    if (domains.has("CONFIGURATION_DISCLOSURE")) {
      plans.push({
        id: `plan-misconfig-disclosure-${target.operationId}`,
        securityDomain: "CONFIGURATION_DISCLOSURE",
        targetOperation: opRef,
        generationReason: `Checks for server banners, X-Powered-By headers, debug tokens, and internal stack traces on ${target.method} ${target.path}.`,
        requiredConfiguration: [],
        readinessStatus: "READY",
        expectedSecurityBehavior: "Responses must suppress software version banners and omit internal stack traces on error.",
      });
    }

    // 6. Transport Security Check Plan
    if (domains.has("TRANSPORT_SECURITY")) {
      plans.push({
        id: `plan-misconfig-transport-${target.operationId}`,
        securityDomain: "TRANSPORT_SECURITY",
        targetOperation: opRef,
        generationReason: `Verifies encrypted transport protocol and guards against credential leakage over plaintext HTTP on ${target.method} ${target.path}.`,
        requiredConfiguration: environmentPolicy?.requiresHttps ? ["requiresHttps"] : [],
        readinessStatus: environmentPolicy?.isProduction && !environmentPolicy?.requiresHttps ? "NEEDS_CONFIGURATION" : "READY",
        expectedSecurityBehavior: "All requests transmitting credentials must use HTTPS in production environments.",
      });
    }
  }

  return plans;
}
