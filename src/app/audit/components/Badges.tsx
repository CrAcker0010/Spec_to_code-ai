"use client";

import React from "react";
import type {
  TestOrigin,
  TestReadinessState,
  ExecutionStatus,
  SecurityFindingStatus,
} from "@/lib/domains/types";
import type { HttpMethod } from "@/lib/tester/types";

export const METHOD_BADGES: Record<HttpMethod, string> = {
  GET: "bg-blue-950/80 text-blue-300 border-blue-700/60",
  POST: "bg-emerald-950/80 text-emerald-300 border-emerald-700/60",
  PUT: "bg-amber-950/80 text-amber-300 border-amber-700/60",
  PATCH: "bg-purple-950/80 text-purple-300 border-purple-700/60",
  DELETE: "bg-rose-950/80 text-rose-300 border-rose-700/60",
};

/**
 * Origin Badge: Clearly differentiates demonstration fixtures from user-generated tests
 */
export function OriginBadge({ origin }: { origin: TestOrigin }) {
  switch (origin) {
    case "DEMO_PRESET":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold tracking-wider font-mono uppercase bg-slate-800 text-slate-300 border border-slate-700">
          DEMO PRESET
        </span>
      );
    case "AUTO_GENERATED":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold tracking-wider font-mono uppercase bg-blue-950 text-blue-300 border border-blue-800">
          AUTO-GENERATED
        </span>
      );
    case "MANUAL":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold tracking-wider font-mono uppercase bg-cyan-950 text-cyan-300 border border-cyan-800">
          MANUAL
        </span>
      );
    case "SECURITY_CANDIDATE":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold tracking-wider font-mono uppercase bg-purple-950 text-purple-300 border border-purple-800">
          SECURITY CANDIDATE
        </span>
      );
    case "VERIFIED_FINDING":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold tracking-wider font-mono uppercase bg-rose-950 text-rose-300 border border-rose-800">
          VERIFIED FINDING
        </span>
      );
    default:
      return null;
  }
}

/**
 * Readiness Badge: Explicitly indicates test prerequisite status before execution
 */
export function ReadinessBadge({ readiness }: { readiness: TestReadinessState }) {
  switch (readiness) {
    case "READY":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold font-mono bg-emerald-950 text-emerald-300 border border-emerald-800">
          READY
        </span>
      );
    case "NEEDS_FIXTURE":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold font-mono bg-blue-950 text-blue-300 border border-blue-800">
          NEEDS FIXTURE
        </span>
      );
    case "NEEDS_AUTH":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold font-mono bg-purple-950 text-purple-300 border border-purple-800">
          NEEDS AUTH
        </span>
      );
    case "NEEDS_POLICY":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold font-mono bg-amber-950 text-amber-300 border border-amber-800">
          NEEDS POLICY
        </span>
      );
    case "NEEDS_AUTHORIZATION_CONTEXT":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold font-mono bg-amber-950 text-amber-300 border border-amber-800">
          NEEDS DUAL-IDENTITY CONTEXT
        </span>
      );
    case "REQUIRES_CONFIRMATION":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold font-mono bg-rose-950 text-rose-300 border border-rose-800">
          REQUIRES CONFIRMATION
        </span>
      );
    case "UNSUPPORTED":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold font-mono bg-slate-800 text-slate-400 border border-slate-700">
          UNSUPPORTED
        </span>
      );
  }
}

/**
 * Execution Status Badge: Displays runtime outcome
 */
export function StatusBadge({ status }: { status: ExecutionStatus }) {
  switch (status) {
    case "PASS":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-emerald-950 text-emerald-300 border border-emerald-800">
          PASS
        </span>
      );
    case "FAIL":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-amber-950 text-amber-300 border border-amber-800">
          FAIL (Violation)
        </span>
      );
    case "ERROR":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-rose-950 text-rose-300 border border-rose-800">
          ERROR (Transport)
        </span>
      );
    case "SKIPPED":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-slate-800 text-slate-300 border border-slate-700">
          SKIPPED
        </span>
      );
    case "INCONCLUSIVE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-slate-900 text-slate-400 border border-slate-800">
          INCONCLUSIVE
        </span>
      );
  }
}

/**
 * Method Badge
 */
export function MethodBadge({ method }: { method: HttpMethod }) {
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-bold border ${
        METHOD_BADGES[method] || "bg-slate-800 text-slate-300 border-slate-700"
      }`}
    >
      {method}
    </span>
  );
}

/**
 * Authentication Verdict Badge: SECURE, VULNERABLE, POTENTIAL, INCONCLUSIVE, ERROR
 */
export function AuthVerdictBadge({
  verdict,
}: {
  verdict: "SECURE" | "VULNERABLE" | "POTENTIAL" | "INCONCLUSIVE" | "ERROR";
}) {
  switch (verdict) {
    case "SECURE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-emerald-950 text-emerald-300 border border-emerald-800">
          SECURE
        </span>
      );
    case "VULNERABLE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-rose-950 text-rose-300 border border-rose-800 animate-pulse">
          VULNERABLE (BYPASS)
        </span>
      );
    case "POTENTIAL":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-amber-950 text-amber-300 border border-amber-800">
          POTENTIAL WEAKNESS
        </span>
      );
    case "INCONCLUSIVE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-amber-950/70 text-amber-400 border border-amber-800/70">
          INCONCLUSIVE
        </span>
      );
    case "ERROR":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-slate-900 text-slate-400 border border-slate-800">
          ERROR
        </span>
      );
  }
}

/**
 * Authorization & BOLA Finding Verdict Badge: CONFIRMED, POTENTIAL, NOT_CONFIRMED, INCONCLUSIVE, ERROR
 */
export function AuthzVerdictBadge({
  verdict,
}: {
  verdict: "CONFIRMED" | "POTENTIAL" | "NOT_CONFIRMED" | "INCONCLUSIVE" | "ERROR";
}) {
  switch (verdict) {
    case "CONFIRMED":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-rose-950 text-rose-300 border border-rose-700 animate-pulse">
          CONFIRMED VULNERABILITY
        </span>
      );
    case "POTENTIAL":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-amber-950 text-amber-300 border border-amber-800">
          POTENTIAL WEAKNESS
        </span>
      );
    case "NOT_CONFIRMED":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-emerald-950 text-emerald-300 border border-emerald-800">
          NOT CONFIRMED (SECURE)
        </span>
      );
    case "INCONCLUSIVE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-slate-900 text-slate-400 border border-slate-800">
          INCONCLUSIVE
        </span>
      );
    case "ERROR":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-rose-950 text-rose-400 border border-rose-900">
          ERROR
        </span>
      );
  }
}

/**
 * Input Security Outcome Badge (Phase 3D-A)
 */
export function InputOutcomeBadge({
  outcome,
}: {
  outcome: "CONFIRMED" | "POTENTIAL" | "NOT_CONFIRMED" | "INCONCLUSIVE" | "NEEDS_FIXTURE" | "NOT_APPLICABLE" | "ERROR";
}) {
  switch (outcome) {
    case "CONFIRMED":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-rose-950 text-rose-300 border border-rose-700 animate-pulse">
          CONFIRMED VULNERABILITY
        </span>
      );
    case "POTENTIAL":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-amber-950 text-amber-300 border border-amber-800">
          POTENTIAL ANOMALY
        </span>
      );
    case "NOT_CONFIRMED":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-emerald-950 text-emerald-300 border border-emerald-800">
          VALIDATED (SECURE)
        </span>
      );
    case "NEEDS_FIXTURE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-blue-950 text-blue-300 border border-blue-800">
          NEEDS FIXTURE
        </span>
      );
    case "NOT_APPLICABLE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-slate-900 text-slate-500 border border-slate-800">
          NOT APPLICABLE
        </span>
      );
    case "INCONCLUSIVE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-slate-900 text-slate-400 border border-slate-800">
          INCONCLUSIVE
        </span>
      );
    case "ERROR":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-rose-950 text-rose-400 border border-rose-900">
          ERROR
        </span>
      );
  }
}

/**
 * Check Readiness Badge (Phase 3D-B Planned Check Item)
 */
export function CheckReadinessBadge({
  readiness,
}: {
  readiness: "READY" | "NEEDS_FIXTURE" | "NEEDS_MUTATION_APPROVAL" | "NEEDS_POLICY" | "NEEDS_AUTH_CONTEXT" | "NEEDS_CONFIGURATION" | "NEEDS_APPROVAL" | "NOT_APPLICABLE" | string;
}) {
  switch (readiness) {
    case "READY":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-emerald-950 text-emerald-300 border border-emerald-800">
          READY
        </span>
      );
    case "NEEDS_APPROVAL":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-amber-950 text-amber-300 border border-amber-800">
          NEEDS APPROVAL
        </span>
      );
    case "NEEDS_CONFIGURATION":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-purple-950 text-purple-300 border border-purple-800">
          NEEDS CONFIG
        </span>
      );
    case "NEEDS_FIXTURE":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-blue-950 text-blue-300 border border-blue-800">
          NEEDS FIXTURE
        </span>
      );
    case "NEEDS_POLICY":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-cyan-950 text-cyan-300 border border-cyan-800">
          NEEDS POLICY
        </span>
      );
    case "NEEDS_AUTH_CONTEXT":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-purple-950 text-purple-300 border border-purple-800">
          NEEDS AUTH CONTEXT
        </span>
      );
    case "NEEDS_MUTATION_APPROVAL":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-amber-950 text-amber-300 border border-amber-800">
          NEEDS MUTATION APPROVAL
        </span>
      );
    case "NOT_APPLICABLE":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-slate-800 text-slate-400 border border-slate-700">
          NOT APPLICABLE
        </span>
      );
  }
}

/**
 * Disclosure Outcome Badge (Phase 3E-A Sensitive Data Scanner)
 */
export function DisclosureOutcomeBadge({
  outcome,
}: {
  outcome:
    | "CONFIRMED_UNAUTHORIZED_DISCLOSURE"
    | "SENSITIVE_DATA_INDICATOR"
    | "INFORMATION_DISCLOSURE"
    | "NO_VULNERABILITY_OBSERVED"
    | "NEEDS_POLICY"
    | "NEEDS_AUTH_CONTEXT"
    | "NEEDS_FIXTURE"
    | "INCONCLUSIVE"
    | "NOT_APPLICABLE"
    | "ERROR";
}) {
  switch (outcome) {
    case "CONFIRMED_UNAUTHORIZED_DISCLOSURE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-rose-950 text-rose-300 border border-rose-700 animate-pulse">
          CONFIRMED DISCLOSURE
        </span>
      );
    case "SENSITIVE_DATA_INDICATOR":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-amber-950 text-amber-300 border border-amber-800">
          SENSITIVE INDICATOR
        </span>
      );
    case "INFORMATION_DISCLOSURE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-purple-950 text-purple-300 border border-purple-800">
          INFO DISCLOSURE
        </span>
      );
    case "NO_VULNERABILITY_OBSERVED":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-emerald-950 text-emerald-300 border border-emerald-800">
          CLEAN (SECURE)
        </span>
      );
    case "NEEDS_POLICY":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-cyan-950 text-cyan-300 border border-cyan-800">
          NEEDS POLICY
        </span>
      );
    case "NEEDS_AUTH_CONTEXT":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-purple-950 text-purple-300 border border-purple-800">
          NEEDS AUTH CONTEXT
        </span>
      );
    case "NEEDS_FIXTURE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-blue-950 text-blue-300 border border-blue-800">
          NEEDS FIXTURE
        </span>
      );
    case "INCONCLUSIVE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-slate-900 text-slate-400 border border-slate-800">
          INCONCLUSIVE
        </span>
      );
    case "NOT_APPLICABLE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-slate-900 text-slate-400 border border-slate-800">
          NOT APPLICABLE
        </span>
      );
    case "ERROR":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-rose-950 text-rose-400 border border-rose-900">
          ERROR
        </span>
      );
  }
}

/**
 * Input Security Finding Classification Badge (Phase 3D-A)
 */
export function InputClassificationBadge({
  classification,
}: {
  classification: "VULNERABILITY" | "CONTRACT_VIOLATION" | "INFO_DISCLOSURE" | "TRANSPORT_FAILURE";
}) {
  switch (classification) {
    case "VULNERABILITY":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-red-950 text-red-300 border border-red-700">
          VULNERABILITY
        </span>
      );
    case "INFO_DISCLOSURE":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-amber-950 text-amber-300 border border-amber-800">
          INFO DISCLOSURE
        </span>
      );
    case "CONTRACT_VIOLATION":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-blue-950 text-blue-300 border border-blue-800">
          CONTRACT VIOLATION
        </span>
      );
    case "TRANSPORT_FAILURE":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-slate-900 text-slate-400 border border-slate-800">
          TRANSPORT FAILURE
        </span>
      );
  }
}

/**
 * Security Finding Severity Badge
 */
export function SeverityBadge({ severity }: { severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" }) {
  switch (severity) {
    case "CRITICAL":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-red-950 text-red-200 border border-red-700">
          CRITICAL
        </span>
      );
    case "HIGH":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-rose-950/80 text-rose-300 border border-rose-600">
          HIGH
        </span>
      );
    case "MEDIUM":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-amber-950/80 text-amber-300 border border-amber-700">
          MEDIUM
        </span>
      );
    case "LOW":
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-blue-950/80 text-blue-300 border border-blue-700">
          LOW
        </span>
      );
    case "INFO":
    default:
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-slate-800 text-slate-300 border border-slate-700">
          INFO
        </span>
      );
  }
}

/**
 * Phase 3E-B: Security Misconfiguration Outcome Badge
 */
export function MisconfigOutcomeBadge({
  outcome,
}: {
  outcome:
    | "CONFIRMED_VULNERABILITY"
    | "SUSPICIOUS_INDICATOR"
    | "SECURITY_RECOMMENDATION"
    | "NO_VULNERABILITY_OBSERVED"
    | "INCONCLUSIVE"
    | "NEEDS_POLICY"
    | "NEEDS_CONFIGURATION"
    | "NOT_APPLICABLE"
    | "EXECUTION_ERROR"
    | string;
}) {
  switch (outcome) {
    case "CONFIRMED_VULNERABILITY":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-rose-950 text-rose-300 border border-rose-700">
          CONFIRMED MISCONFIG
        </span>
      );
    case "SUSPICIOUS_INDICATOR":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-amber-950 text-amber-300 border border-amber-800">
          SUSPICIOUS INDICATOR
        </span>
      );
    case "SECURITY_RECOMMENDATION":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-blue-950 text-blue-300 border border-blue-800">
          RECOMMENDATION
        </span>
      );
    case "NO_VULNERABILITY_OBSERVED":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-emerald-950 text-emerald-300 border border-emerald-800">
          SECURE
        </span>
      );
    case "NEEDS_POLICY":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-cyan-950 text-cyan-300 border border-cyan-800">
          NEEDS POLICY
        </span>
      );
    case "NEEDS_CONFIGURATION":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-purple-950 text-purple-300 border border-purple-800">
          NEEDS CONFIG
        </span>
      );
    case "NOT_APPLICABLE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-slate-900 text-slate-400 border border-slate-700">
          N/A
        </span>
      );
    case "INCONCLUSIVE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-yellow-950 text-yellow-400 border border-yellow-800">
          INCONCLUSIVE
        </span>
      );
    case "EXECUTION_ERROR":
    default:
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-neutral-900 text-neutral-400 border border-neutral-700">
          ERROR
        </span>
      );
  }
}

/**
 * Phase 3F: Resource Consumption Outcome Badge
 */
export function ResourceOutcomeBadge({
  outcome,
}: {
  outcome:
    | "CONFIRMED_VULNERABILITY"
    | "SUSPICIOUS_INDICATOR"
    | "SECURITY_RECOMMENDATION"
    | "NO_VULNERABILITY_OBSERVED"
    | "INCONCLUSIVE"
    | "NEEDS_POLICY"
    | "NEEDS_APPROVAL"
    | "NEEDS_FIXTURE"
    | "NOT_APPLICABLE"
    | "EXECUTION_ERROR"
    | string;
}) {
  switch (outcome) {
    case "CONFIRMED_VULNERABILITY":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-rose-950 text-rose-300 border border-rose-700">
          CONFIRMED VULNERABILITY
        </span>
      );
    case "SUSPICIOUS_INDICATOR":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-amber-950 text-amber-300 border border-amber-800">
          SUSPICIOUS INDICATOR
        </span>
      );
    case "SECURITY_RECOMMENDATION":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-blue-950 text-blue-300 border border-blue-800">
          RECOMMENDATION
        </span>
      );
    case "NO_VULNERABILITY_OBSERVED":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-emerald-950 text-emerald-300 border border-emerald-800">
          PROTECTED
        </span>
      );
    case "NEEDS_POLICY":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-cyan-950 text-cyan-300 border border-cyan-800">
          NEEDS POLICY
        </span>
      );
    case "NEEDS_APPROVAL":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-purple-950 text-purple-300 border border-purple-800">
          NEEDS APPROVAL
        </span>
      );
    case "INCONCLUSIVE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-yellow-950 text-yellow-400 border border-yellow-800">
          INCONCLUSIVE
        </span>
      );
    case "NOT_APPLICABLE":
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-slate-900 text-slate-400 border border-slate-700">
          N/A
        </span>
      );
    case "EXECUTION_ERROR":
    default:
      return (
        <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-bold font-mono bg-neutral-900 text-neutral-400 border border-neutral-700">
          ERROR
        </span>
      );
  }
}
