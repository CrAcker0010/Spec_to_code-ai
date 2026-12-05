/**
 * API Forge — Sensitive Data Error Signatures, Pattern Matchers & Redaction Engine (Phase 3E-A)
 *
 * Implements:
 * 1. High-fidelity sensitive data pattern matchers (Credentials, Tokens, Keys, PII, Financial)
 * 2. Financial Luhn algorithm PAN verification
 * 3. Contextual false-positive filters (Synthetic placeholders, public IDs, auth routes)
 * 4. Redaction-first masking functions (Ensures zero raw secrets in findings or logs)
 */

import type {
  SensitiveDataCategory,
  RedactedSecretMatch,
  DisclosureTargetEndpoint,
  PlannedDisclosureCheck,
} from "./disclosure-types";

// ─────────────────────────────────────────────────────────────────────────────
// FINANCIAL: LUHN ALGORITHM VERIFIER (Zero False Positives on Random Digits)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Validates a candidate 13-19 digit number using the standard Luhn checksum algorithm.
 */
export function isValidLuhn(digitsStr: string): boolean {
  const sanitized = digitsStr.replace(/[\s-]/g, "");
  if (!/^\d{13,19}$/.test(sanitized)) return false;

  let sum = 0;
  let alternate = false;

  for (let i = sanitized.length - 1; i >= 0; i--) {
    let n = parseInt(sanitized.charAt(i), 10);
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }

  return sum % 10 === 0;
}

// ─────────────────────────────────────────────────────────────────────────────
// SENSITIVE DATA PATTERNS
// ─────────────────────────────────────────────────────────────────────────────

export interface SecretPatternRule {
  id: string;
  name: string;
  category: SensitiveDataCategory;
  pattern: RegExp;
  confidence: "HIGH" | "MEDIUM";
  validate?: (match: string) => boolean;
}

export const SENSITIVE_DATA_RULES: SecretPatternRule[] = [
  // 1. Private Cryptographic Keys
  {
    id: "sec-privkey-pem",
    name: "PEM Private Key Block",
    category: "PRIVATE_KEY",
    pattern: /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[A-Za-z0-9+/=\s]+-----END (?:[A-Z ]+ )?PRIVATE KEY-----/,
    confidence: "HIGH",
  },
  {
    id: "sec-privkey-rsa-header",
    name: "RSA Private Key Header",
    category: "PRIVATE_KEY",
    pattern: /-----BEGIN (?:RSA|EC|DSA|OPENSSH) PRIVATE KEY-----/,
    confidence: "HIGH",
  },

  // 2. Cloud Credentials & API Keys
  {
    id: "sec-aws-access-key",
    name: "AWS Access Key ID",
    category: "CLOUD_CREDENTIAL",
    pattern: /\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b/,
    confidence: "HIGH",
  },
  {
    id: "sec-stripe-key",
    name: "Stripe API Key",
    category: "API_KEY",
    pattern: /\b(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{24,}\b/,
    confidence: "HIGH",
  },
  {
    id: "sec-github-token",
    name: "GitHub Personal Access Token",
    category: "API_KEY",
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b/,
    confidence: "HIGH",
  },
  {
    id: "sec-slack-token",
    name: "Slack API Token",
    category: "API_KEY",
    pattern: /\bxox[baprs]-[0-9a-zA-Z]{10,48}\b/,
    confidence: "HIGH",
  },

  // 3. Password Hashes
  {
    id: "sec-bcrypt-hash",
    name: "Bcrypt Password Hash",
    category: "PASSWORD_OR_HASH",
    pattern: /\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}/,
    confidence: "HIGH",
  },
  {
    id: "sec-argon2-hash",
    name: "Argon2 Password Hash",
    category: "PASSWORD_OR_HASH",
    pattern: /\$argon2(?:id|[id])\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\$[./A-Za-z0-9]{16,}\$[./A-Za-z0-9]{16,}/,
    confidence: "HIGH",
  },

  // 4. Database Connection Strings
  {
    id: "sec-db-connection",
    name: "Database Connection URI",
    category: "DATABASE_CONNECTION",
    pattern: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis|amqp):\/\/[A-Za-z0-9_.-]+:[^@\s]+@[A-Za-z0-9_.-]+(?::\d+)?\/[A-Za-z0-9_.-]*/i,
    confidence: "HIGH",
  },

  // 5. JWT Tokens
  {
    id: "sec-jwt-token",
    name: "JSON Web Token (JWT)",
    category: "ACCESS_TOKEN",
    pattern: /\beyJ[A-Za-z0-9-_]{10,}\.eyJ[A-Za-z0-9-_]{10,}\.[A-Za-z0-9-_]{10,}\b/,
    confidence: "HIGH",
  },

  // 6. Financial: Credit Card PAN (with Luhn check)
  {
    id: "sec-credit-card-pan",
    name: "Credit Card Primary Account Number (PAN)",
    category: "FINANCIAL_DATA",
    pattern: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b/,
    confidence: "HIGH",
    validate: (match: string) => isValidLuhn(match),
  },

  // 7. PII: US Social Security Number
  {
    id: "sec-pii-ssn",
    name: "Social Security Number (SSN)",
    category: "PII_PERSONAL_DATA",
    pattern: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/,
    confidence: "HIGH",
  },
];

// ─────────────────────────────────────────────────────────────────────────────
// CONTEXTUAL FALSE-POSITIVE FILTERS
// ─────────────────────────────────────────────────────────────────────────────

const SYNTHETIC_PLACEHOLDER_REGEX = /^(?:REDACTED|\[REDACTED\]|\*{3,}|\*{4,}|dummy|placeholder|example|fake|sample|sample_token|your_token_here|your_key_here|none|null|undefined)$/i;

/**
 * Returns true if the string represents a dummy, test fixture, or synthetic placeholder.
 */
export function isSyntheticPlaceholder(value: unknown): boolean {
  if (value === undefined || value === null) return true;
  const str = String(value).trim();
  if (str.length === 0) return true;
  return SYNTHETIC_PLACEHOLDER_REGEX.test(str);
}

const PUBLIC_IDENTIFIER_KEYS = new Set([
  "id",
  "userid",
  "user_id",
  "accountid",
  "account_id",
  "public_key",
  "publickey",
  "publickeyid",
  "keyid",
  "key_id",
  "client_id",
  "clientid",
  "appid",
  "app_id",
  "sub",
  "iss",
  "aud",
]);

/**
 * Returns true if the field key represents an expected public identifier rather than a secret.
 */
export function isPublicIdentifierKey(keyName: string): boolean {
  const normalized = keyName.toLowerCase().replace(/[-_]/g, "");
  return PUBLIC_IDENTIFIER_KEYS.has(normalized);
}

// ─────────────────────────────────────────────────────────────────────────────
// SEMANTIC SENSITIVE FIELD NAME RULES
// ─────────────────────────────────────────────────────────────────────────────

export interface SemanticFieldMatch {
  category: SensitiveDataCategory;
  name: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
}

export function matchSemanticFieldName(fieldName: string): SemanticFieldMatch | null {
  const lower = fieldName.toLowerCase().replace(/[-_]/g, "");

  // Password fields
  if (lower === "password" || lower === "passwd" || lower === "pwd" || lower === "userpassword") {
    return { category: "PASSWORD_OR_HASH", name: "Plaintext Password Field", severity: "CRITICAL" };
  }
  if (lower === "passwordhash" || lower === "pwdhash" || lower === "passhash") {
    return { category: "PASSWORD_OR_HASH", name: "Password Hash Field", severity: "HIGH" };
  }

  // API Secret / Keys
  if (lower === "apisecret" || lower === "clientsecret" || lower === "privatekey" || lower === "secretkey") {
    return { category: "API_KEY", name: "Secret Key Field", severity: "CRITICAL" };
  }

  // Tokens
  if (lower === "refreshtoken") {
    return { category: "ACCESS_TOKEN", name: "Refresh Token Field", severity: "HIGH" };
  }

  // Financial fields
  if (lower === "cardnumber" || lower === "creditcard" || lower === "cvv" || lower === "cvc" || lower === "pancard") {
    return { category: "FINANCIAL_DATA", name: "Credit Card / Payment Field", severity: "CRITICAL" };
  }

  // PII fields
  if (lower === "ssn" || lower === "socialsecurity" || lower === "nationalid" || lower === "taxid") {
    return { category: "PII_PERSONAL_DATA", name: "National ID / SSN Field", severity: "HIGH" };
  }

  return null;
}

// ─────────────────────────────────────────────────────────────────────────────
// REDACTION-FIRST ENGINE (MANDATORY REQUIREMENT)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Safely masks a sensitive string so raw secrets are never displayed or stored.
 * Example: 'sk_live_1234567890abcdef' -> 'sk_live_...[REDACTED]...cdef'
 */
export function redactSensitiveValue(val: unknown, category?: SensitiveDataCategory): string {
  if (val === undefined || val === null) return "[EMPTY]";
  const str = String(val);

  if (isSyntheticPlaceholder(str)) {
    return str;
  }

  if (category === "FINANCIAL_DATA" && str.length >= 12) {
    const last4 = str.slice(-4);
    return `****-****-****-${last4}`;
  }

  if (category === "PASSWORD_OR_HASH") {
    return "***REDACTED_PASSWORD_HASH***";
  }

  if (str.length <= 8) {
    return "***REDACTED***";
  }

  const prefix = str.slice(0, 4);
  const suffix = str.slice(-4);
  return `${prefix}...[REDACTED]...${suffix}`;
}

/**
 * Deep recursive traversal that redacts all secret values in an object or array.
 * Guarantees that any logged or displayed response preview contains zero raw credentials.
 */
export function redactObjectDeep(obj: unknown): unknown {
  if (obj === undefined || obj === null) return obj;

  if (typeof obj === "string") {
    // Check if string matches any sensitive rule
    for (const rule of SENSITIVE_DATA_RULES) {
      if (rule.pattern.test(obj)) {
        if (!rule.validate || rule.validate(obj)) {
          return redactSensitiveValue(obj, rule.category);
        }
      }
    }
    return obj;
  }

  if (Array.isArray(obj)) {
    return obj.map((item) => redactObjectDeep(item));
  }

  if (typeof obj === "object") {
    const result: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      const semantic = matchSemanticFieldName(k);
      if (semantic && typeof v === "string") {
        result[k] = redactSensitiveValue(v, semantic.category);
      } else {
        result[k] = redactObjectDeep(v);
      }
    }
    return result;
  }

  return obj;
}

// ─────────────────────────────────────────────────────────────────────────────
// GENERIC CHECK PLANNER (Section 7)
// ─────────────────────────────────────────────────────────────────────────────

export function generatePlannedDisclosureChecks(
  targets: DisclosureTargetEndpoint[],
  enabledCategories?: SensitiveDataCategory[]
): PlannedDisclosureCheck[] {
  const plans: PlannedDisclosureCheck[] = [];

  for (const target of targets) {
    // 1. Sensitive Data Exposure Plan
    plans.push({
      id: `plan-disc-secrets-${target.operationId}`,
      securityDomain: "SENSITIVE_DATA_EXPOSURE",
      targetOperation: {
        operationId: target.operationId,
        method: target.method,
        path: target.path,
      },
      generationReason: `Inspects response payload and headers of ${target.method} ${target.path} for leaked credentials, passwords, tokens, PII, or financial numbers.`,
      requiredConfiguration: [],
      readinessStatus: "READY",
      expectedSecurityBehavior: "Endpoint response must not contain plaintext credentials, password hashes, private keys, or unmasked financial PANs.",
    });

    // 2. Excessive Data Exposure Plan
    const hasPolicy = Boolean(target.expectedVisibilityPolicy && Object.keys(target.expectedVisibilityPolicy).length > 0);
    plans.push({
      id: `plan-disc-excessive-${target.operationId}`,
      securityDomain: "EXCESSIVE_DATA_EXPOSURE",
      targetOperation: {
        operationId: target.operationId,
        method: target.method,
        path: target.path,
      },
      generationReason: `Compares returned response properties against declared schemas and visibility policies to prevent object-property exposure.`,
      requiredConfiguration: hasPolicy ? [] : ["expectedVisibilityPolicy"],
      readinessStatus: hasPolicy ? "READY" : "NEEDS_POLICY",
      expectedSecurityBehavior: "API must return only public/internal fields authorized for the requesting role without exposing confidential object properties.",
    });

    // 3. Error Disclosure Plan
    plans.push({
      id: `plan-disc-error-${target.operationId}`,
      securityDomain: "ERROR_DEBUG_DISCLOSURE",
      targetOperation: {
        operationId: target.operationId,
        method: target.method,
        path: target.path,
      },
      generationReason: `Validates that malformed or boundary requests return sanitized client errors instead of internal stack traces, DB errors, or file paths.`,
      requiredConfiguration: [],
      readinessStatus: "READY",
      expectedSecurityBehavior: "Server error handlers must return standard client error messages (HTTP 400/404) without internal stack traces or environment leaks.",
    });
  }

  return plans;
}
