/**
 * API Forge — Central Testing Domain Registry
 *
 * Implements a unified, extensible catalog of all testing disciplines across:
 * - Phase 3A: Functional & CRUD testing (AVAILABLE)
 * - Phase 3B: API Discovery & OpenAPI Contract Testing (AVAILABLE)
 * - Phase 3C: Authentication, BOLA/IDOR & Property-Level Auth (PLANNED)
 * - Phase 3D: Input Security & Injection (PLANNED)
 * - Phase 3E: Security Misconfiguration & Headers (PLANNED)
 * - Phase 3F: Rate Limiting & Resource Consumption (PLANNED)
 * - Phase 3G: Reliability, Fuzzing & Availability (PLANNED)
 * - Phase 3H: Compliance & Unified Reporting (AVAILABLE)
 */

import type { TestingDomain } from "./types";

export const TESTING_DOMAINS: TestingDomain[] = [
  // ── CORE TESTING DOMAINS ───────────────────────────────────────────────────
  {
    id: "discovery",
    displayName: "API Discovery & Schema Inspection",
    shortName: "API Discovery",
    category: "core",
    phase: "Phase 3B",
    status: "AVAILABLE",
    description: "Multi-modal specification discovery from files, URL probes, or manual definitions.",
    details: "Parses OpenAPI 3.0.x and 3.1.x (JSON/YAML), probes standard endpoints with SSRF defense, and builds normalized API inventories.",
    supportedTypes: ["OpenAPI Import", "URL Documentation Probe", "Manual Endpoint Modeling"],
    prerequisites: ["Target Base URL or OpenAPI document content"],
    defaultEnabled: true,
  },
  {
    id: "functional",
    displayName: "Functional API Testing",
    shortName: "Functional",
    category: "core",
    phase: "Phase 3A",
    status: "AVAILABLE",
    description: "End-to-end request builder, assertions, CRUD sequencing, and dynamic variable chaining.",
    details: "Executes sequential test suites with context variable extraction (e.g. {{id}} from POST responses), strict timeouts, and deep JSON assertions.",
    supportedTypes: ["Custom Request Builder", "Sequential CRUD Suites", "Status Assertions", "JSONPath Assertions"],
    prerequisites: ["Target API endpoint URL"],
    defaultEnabled: true,
  },
  {
    id: "contract",
    displayName: "OpenAPI Contract & Schema Conformance",
    shortName: "Contract Conformance",
    category: "core",
    phase: "Phase 3B",
    status: "AVAILABLE",
    description: "Validates actual API responses against documented OpenAPI 3.0/3.1 contracts with exact mismatch locations.",
    details: "Employs dual Ajv/Ajv2020 validation engines. Detects missing fields, invalid types, undocumented status codes, forbidden additionalProperties, and malformed headers.",
    supportedTypes: [
      "Response Schema Conformance",
      "Request Fixture Validation",
      "HTTP Status Code Matching",
      "Content-Type Conformance",
      "Response Header Validation",
      "Negative Contract Tests",
    ],
    prerequisites: ["OpenAPI specification", "Reachable target API instance"],
    defaultEnabled: true,
  },

  // ── SECURITY SCANNER DOMAINS (PHASE 3C ONWARD) ─────────────────────────────
  {
    id: "sec-auth",
    displayName: "Authentication Security",
    shortName: "Authentication",
    category: "security",
    phase: "Phase 3C-A",
    status: "AVAILABLE",
    description: "Evidence-based testing for missing and invalid credentials across Bearer, API Key, Basic, and Cookie auth schemes.",
    details: "Executes comparative baseline vs probe requests. Flags unprotected endpoints and improper credential validation with concrete HTTP evidence.",
    supportedTypes: [
      "Missing Credentials Probe",
      "Invalid Credentials Probe",
      "Bearer Token Verification",
      "API Key (Header & Query) Verification",
      "Basic Auth Verification",
      "Cookie Session Verification",
    ],
    prerequisites: ["Documented authentication scheme or protected endpoints", "Valid baseline credentials for test identity"],
    findingCategories: ["Unprotected Endpoint (Missing Auth)", "Improper Credential Validation", "Broken Authentication"],
    owaspReference: "API2:2023 - Broken Authentication",
    defaultEnabled: true,
  },
  {
    id: "sec-authz",
    displayName: "Authorization & BOLA / IDOR",
    shortName: "Authorization (BOLA & BFLA)",
    category: "security",
    phase: "Phase 3C-B",
    status: "AVAILABLE",
    description: "Evaluates cross-tenant resource access (BOLA) and function-level privilege escalation (BFLA) using dual test identities.",
    details: "Executes comparative baseline vs cross-access probes. Identifies unauthorized access to other tenants' objects and administrative routes with empirical evidence.",
    supportedTypes: [
      "Cross-User Resource Access (BOLA / IDOR)",
      "Horizontal Privilege Escalation",
      "Function-Level Authorization (BFLA)",
      "Role-Based Access Control (RBAC) Verification",
    ],
    prerequisites: ["Two authorized test identities (User A & User B)", "Configured resource ownership mapping"],
    findingCategories: ["Broken Object Level Authorization (API1:2023)", "Broken Function Level Authorization (API5:2023)"],
    owaspReference: "API1:2023 - Broken Object Level Authorization & API5:2023 - Broken Function Level Authorization",
    defaultEnabled: true,
  },
  {
    id: "sec-input",
    displayName: "Injection & Advanced Input Security",
    shortName: "Input Security",
    category: "security",
    phase: "Phase 3D-A/3D-B",
    status: "AVAILABLE",
    description: "Empirical testing for SQL/NoSQL injection, type confusion, command injection indicators, template expression evaluation, path traversal confinement, CRLF header injection, and JSON parser confusion.",
    details: "Phase 3D-A: SQL/NoSQL syntax indicators, multi-family database error disclosures, type confusion, schema bypass, boundary values, stack trace disclosure. Phase 3D-B: Inert shell metacharacter indicators, template math expression evaluation, safe path traversal fixture confinement, CRLF response header injection, JSON deep nesting parser confusion.",
    supportedTypes: [
      "SQL Injection Indicators",
      "NoSQL Operator Interpretation",
      "Type Confusion Probing",
      "Schema Validation Bypass",
      "Boundary Value Validation",
      "Error & Stack Trace Disclosure",
      "Command Injection Indicators",
      "Template Expression Evaluation",
      "Path Traversal Indicators",
      "HTTP Header Injection (CRLF)",
      "JSON Parser Confusion",
    ],
    prerequisites: ["Target endpoint with discovered inputs or manual schema", "Reachable baseline API instance"],
    findingCategories: [
      "SQL Injection Indicator (API8:2023)",
      "NoSQL Injection Indicator (API8:2023)",
      "Type Confusion / Validation Weakness",
      "Command Injection Indicator",
      "Server-Side Template Injection Indicator",
      "Path Traversal Vulnerability",
      "HTTP Header Injection (CRLF)",
      "Information Disclosure",
    ],
    owaspReference: "API8:2023 - Security Misconfiguration",
    defaultEnabled: true,
  },
  {
    id: "sec-data",
    displayName: "Sensitive Data & Property-Level Auth (BOPLA)",
    shortName: "Property-Level Auth & Mass Assignment",
    category: "security",
    phase: "Phase 3C-B",
    status: "AVAILABLE",
    description: "Detects mass-assignment risks, privileged field mutation, and unauthorized property updates.",
    details: "Tests whether lower-privileged identities can inject administrative properties (e.g. role, is_admin) and verifies backend persistence with explicit approval.",
    supportedTypes: [
      "Mass Assignment Vulnerability Probe",
      "Privilege Property Mutation (BOPLA)",
      "Persistence Verification of Injected Fields",
    ],
    prerequisites: ["Request schemas with object definitions", "Disposable resource with explicit mutation approval"],
    findingCategories: ["Mass Assignment", "Broken Object Property Level Authorization (API3:2023)"],
    owaspReference: "API3:2023 - Broken Object Property Level Authorization",
    defaultEnabled: true,
  },
  {
    id: "sec-config",
    displayName: "Security Configuration & Headers",
    shortName: "Security Config",
    category: "security",
    phase: "Phase 3E",
    status: "PLANNED",
    description: "Audits HTTP security headers, CORS policies, verbose error messages, and deprecated API versions.",
    details: "Checks for missing Content-Security-Policy, Strict-Transport-Security, overly permissive CORS (`Access-Control-Allow-Origin: *`), and stack trace exposure.",
    supportedTypes: ["CORS Configuration Audit", "Security Headers Check (HSTS, CSP)", "Verbose Error Leakage", "Deprecated Version Exposure"],
    prerequisites: ["Reachable HTTP target"],
    findingCategories: ["Permissive CORS", "Missing Security Headers", "Information Disclosure in Stack Traces", "Deprecated API Endpoint"],
    owaspReference: "API8:2023 - Security Misconfiguration",
    defaultEnabled: false,
  },
  {
    id: "sec-rate",
    displayName: "Rate Limiting & Resource Consumption",
    shortName: "Rate Limiting",
    category: "security",
    phase: "Phase 3F",
    status: "PLANNED",
    description: "Audits request rate limits, pagination bounds, and oversized payload handling to protect availability.",
    details: "Tests boundary parameters (e.g. limit=10000000), burst request throttling, and payload size restriction enforcement.",
    supportedTypes: ["Pagination Limit Enforcement", "Burst Rate Throttling Check", "Payload Size Boundary Test"],
    prerequisites: ["Target endpoint with query limit or upload body"],
    findingCategories: ["Lack of Rate Limiting", "Unrestricted Pagination Limit", "Large Payload Denial of Service"],
    owaspReference: "API4:2023 - Unrestricted Resource Consumption",
    defaultEnabled: false,
  },
  {
    id: "sec-reliability",
    displayName: "Reliability & Availability Testing",
    shortName: "Reliability",
    category: "security",
    phase: "Phase 3G",
    status: "PLANNED",
    description: "Measures latency stability, connection teardown under strain, and graceful error handling.",
    details: "Executes bounded sequential load pulses to measure server latency variance and error handling consistency under rapid invocation.",
    supportedTypes: ["Latency Jitter Analysis", "Connection Teardown Check", "Error Recovery Verification"],
    prerequisites: ["Dedicated test instance"],
    findingCategories: ["High Latency Variance", "Socket Leaks", "Unhandled Server Exceptions"],
    defaultEnabled: false,
  },

  // ── REPORTING DOMAIN ───────────────────────────────────────────────────────
  {
    id: "reports",
    displayName: "Audit & Assessment Reports",
    shortName: "Reports",
    category: "reporting",
    phase: "Phase 3H",
    status: "AVAILABLE",
    description: "Comprehensive summaries of functional passes, contract violations, candidate opportunities, and transport status.",
    details: "Collates empirical evidence, sanitized request/response previews, exact JSON mismatch locations, and remediation guidelines.",
    supportedTypes: ["Executive Summary", "Contract Violation Breakdown", "Security Candidate Log", "Remediation Guidance"],
    prerequisites: ["At least one completed test run"],
    defaultEnabled: true,
  },
];

/**
 * Retrieves a domain by its unique ID.
 */
export function getDomainById(id: string): TestingDomain | undefined {
  return TESTING_DOMAINS.find((d) => d.id === id);
}

/**
 * Retrieves domains filtered by category (core, security, reporting).
 */
export function getDomainsByCategory(category: TestingDomain["category"]): TestingDomain[] {
  return TESTING_DOMAINS.filter((d) => d.category === category);
}

/**
 * Retrieves only currently implemented / available domains.
 */
export function getAvailableDomains(): TestingDomain[] {
  return TESTING_DOMAINS.filter((d) => d.status === "AVAILABLE");
}
