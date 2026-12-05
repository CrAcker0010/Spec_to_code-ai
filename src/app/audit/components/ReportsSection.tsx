"use client";

import React, { useState } from "react";
import {
  FileText,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  AlertCircle,
  ShieldCheck,
  ShieldAlert,
  Download,
  Copy,
  Check,
  Code2,
  ChevronRight,
  ExternalLink,
  Info,
  Search,
  Lock,
  Users,
  Gauge,
} from "lucide-react";
import type { ContractTestSuiteResponse, OpenApiSpecSummary, ContractValidationMismatch } from "@/lib/contract/types";
import type { TestSuiteResponse } from "@/lib/tester/types";
import type { TestPlan, SecurityTestOpportunity } from "@/lib/discovery/types";
import type { AuthTestSuiteResponse } from "@/lib/security/types";
import type { AuthzTestSuiteResponse } from "@/lib/security/authz-types";
import type { InputSecuritySuiteResponse } from "@/lib/security/input-types";
import type { DisclosureScanResponse } from "@/lib/security/disclosure-types";
import type { MisconfigScanResponse } from "@/lib/security/misconfig-types";
import type { ResourceScanResponse } from "@/lib/security/resource-types";
import {
  MethodBadge,
  StatusBadge,
  OriginBadge,
  AuthVerdictBadge,
  AuthzVerdictBadge,
  InputOutcomeBadge,
  InputClassificationBadge,
  DisclosureOutcomeBadge,
  MisconfigOutcomeBadge,
  ResourceOutcomeBadge,
  SeverityBadge,
} from "./Badges";
import { Terminal, Key } from "lucide-react";

interface ReportsSectionProps {
  targetBaseUrl: string;
  specSummary: OpenApiSpecSummary | null;
  contractResponse: ContractTestSuiteResponse | null;
  functionalResponse: TestSuiteResponse | null;
  testPlan: TestPlan | null;
  authTestResponse?: AuthTestSuiteResponse | null;
  authzTestResponse?: AuthzTestSuiteResponse | null;
  inputTestResponse?: InputSecuritySuiteResponse | null;
  disclosureTestResponse?: DisclosureScanResponse | null;
  misconfigTestResponse?: MisconfigScanResponse | null;
  resourceTestResponse?: ResourceScanResponse | null;
  onNavigateToTab?: (tab: "discovery" | "functional" | "contract" | "security") => void;
}

export function ReportsSection({
  targetBaseUrl,
  specSummary,
  contractResponse,
  functionalResponse,
  testPlan,
  authTestResponse,
  authzTestResponse,
  inputTestResponse,
  disclosureTestResponse,
  misconfigTestResponse,
  resourceTestResponse,
  onNavigateToTab,
}: ReportsSectionProps) {
  const [activeReportTab, setActiveReportTab] = useState<
    "contract" | "resource" | "misconfig" | "disclosure" | "authz" | "input" | "auth" | "functional" | "security" | "remediation" | "export"
  >("contract");
  const [copied, setCopied] = useState(false);
  const [searchFilter, setSearchFilter] = useState("");

  // Aggregate stats
  const functionalTotal = functionalResponse?.summary.total || 0;
  const functionalPassed = functionalResponse?.summary.passed || 0;
  const functionalFailed = functionalResponse?.summary.failed || 0;
  const functionalErrors = functionalResponse?.summary.errors || 0;

  const contractTotal = contractResponse?.summary.total || 0;
  const contractPassed = contractResponse?.summary.passed || 0;
  const contractFailed = contractResponse?.summary.failed || 0;
  const contractErrors = contractResponse?.summary.errors || 0;

  const authTotal = authTestResponse?.summary.total || 0;
  const authVulnerable = authTestResponse?.summary.vulnerable || 0;
  const authSecure = authTestResponse?.summary.secure || 0;
  const authErrors = authTestResponse?.summary.errors || 0;

  const authzTotal = authzTestResponse?.summary.total || 0;
  const authzConfirmed = authzTestResponse?.summary.confirmed || 0;
  const authzPotential = authzTestResponse?.summary.potential || 0;
  const authzSecure = authzTestResponse?.summary.notConfirmed || 0;
  const authzErrors = authzTestResponse?.summary.errors || 0;

  const inputTotal = inputTestResponse?.summary.totalChecks || 0;
  const inputConfirmed = inputTestResponse?.summary.confirmed || 0;
  const inputPotential = inputTestResponse?.summary.potential || 0;
  const inputSecure = inputTestResponse?.summary.notConfirmed || 0;
  const inputErrors = inputTestResponse?.summary.errors || 0;

  const disclosureTotal = disclosureTestResponse?.summary.totalChecks || 0;
  const disclosureConfirmed = disclosureTestResponse?.summary.confirmedUnauthorized || 0;
  const disclosurePotential = disclosureTestResponse?.summary.sensitiveIndicators || 0;
  const disclosureSecure = disclosureTestResponse?.summary.cleanCount || 0;
  const disclosureErrors = disclosureTestResponse?.summary.errorsCount || 0;

  const misconfigTotal = misconfigTestResponse?.summary.totalChecks || 0;
  const misconfigConfirmed = misconfigTestResponse?.summary.confirmedVulnerabilities || 0;
  const misconfigSuspicious = misconfigTestResponse?.summary.suspiciousIndicators || 0;
  const misconfigRecommendations = misconfigTestResponse?.summary.recommendations || 0;
  const misconfigClean = misconfigTestResponse?.summary.noVulnerabilityObserved || 0;

  const resourceTotal = resourceTestResponse?.summary.totalExecutedChecks || 0;
  const resourceConfirmed = resourceTestResponse?.summary.confirmedVulnerabilities || 0;
  const resourceSuspicious = resourceTestResponse?.summary.suspiciousIndicators || 0;

  const totalConfirmedVulns = authVulnerable + authzConfirmed + inputConfirmed + disclosureConfirmed + misconfigConfirmed + resourceConfirmed;

  // Compute real empirical severity distribution across executed security findings
  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const addSeverity = (sev?: string) => {
    const upper = (sev || "INFO").toUpperCase();
    if (upper === "CRITICAL") severityCounts.CRITICAL++;
    else if (upper === "HIGH") severityCounts.HIGH++;
    else if (upper === "MEDIUM") severityCounts.MEDIUM++;
    else if (upper === "LOW") severityCounts.LOW++;
    else severityCounts.INFO++;
  };
  authTestResponse?.results.filter((r) => r.verdict === "VULNERABLE").forEach((r) => addSeverity(r.severity));
  authzTestResponse?.results.filter((r) => r.verdict === "CONFIRMED" || r.verdict === "POTENTIAL").forEach((r) => addSeverity(r.severity));
  inputTestResponse?.findings.filter((f) => f.outcome === "CONFIRMED" || f.outcome === "POTENTIAL").forEach((f) => addSeverity(f.severity));
  disclosureTestResponse?.findings.filter((f) => f.outcome !== "NO_VULNERABILITY_OBSERVED" && f.outcome !== "NOT_APPLICABLE").forEach((f) => addSeverity(f.severity));
  misconfigTestResponse?.findings.filter((f) => f.outcome !== "NO_VULNERABILITY_OBSERVED" && f.outcome !== "NOT_APPLICABLE").forEach((f) => addSeverity(f.severity));
  resourceTestResponse?.findings.filter((f) => f.outcome !== "NO_VULNERABILITY_OBSERVED" && f.outcome !== "NOT_APPLICABLE").forEach((f) => addSeverity(f.severity));
  const totalSeverityFindings =
    severityCounts.CRITICAL + severityCounts.HIGH + severityCounts.MEDIUM + severityCounts.LOW + severityCounts.INFO;

  // Flatten all contract mismatches with metadata
  interface MismatchWithContext extends ContractValidationMismatch {
    operationId: string;
    method: string;
    path: string;
    httpStatus: number | null;
  }

  const allMismatches: MismatchWithContext[] = [];
  if (contractResponse?.results) {
    contractResponse.results.forEach((r) => {
      if (r.mismatches && r.mismatches.length > 0) {
        r.mismatches.forEach((m) => {
          allMismatches.push({
            ...m,
            operationId: r.operationId,
            method: r.method,
            path: r.path,
            httpStatus: r.httpStatus,
          });
        });
      }
    });
  }

  const transportErrors =
    (contractErrors || 0) + (functionalErrors || 0) + (authErrors || 0) + (authzErrors || 0) + (inputErrors || 0);
  const securityCandidatesCount = testPlan?.securityOpportunities?.length || 0;

  // Automated remediation rule suggestions based on mismatches & security findings
  const generateRemediationAdvice = () => {
    const adviceList: { title: string; detail: string; impactedCount: number; category: string }[] = [];

    // 1. Authorization & BOLA Findings Remediation (Phase 3C-B)
    const confirmedAuthz = authzTestResponse?.results.filter((r) => r.verdict === "CONFIRMED") || [];
    if (confirmedAuthz.length > 0) {
      const bolaVulns = confirmedAuthz.filter((r) => r.vulnerabilityType === "BOLA_IDOR");
      if (bolaVulns.length > 0) {
        adviceList.push({
          title: "Broken Object Level Authorization / BOLA (API1:2023)",
          detail: `Cross-tenant resource access was confirmed on: ${bolaVulns.map((r) => `[${r.method} ${r.targetPath}]`).join(", ")}. Implement database-level record ownership checks (e.g. WHERE id = ? AND owner_id = req.user.id) before returning resource data.`,
          impactedCount: bolaVulns.length,
          category: "Object-Level Authorization",
        });
      }

      const bflaVulns = confirmedAuthz.filter((r) => r.vulnerabilityType === "BFLA_PRIVILEGE_ESCALATION");
      if (bflaVulns.length > 0) {
        adviceList.push({
          title: "Broken Function Level Authorization / BFLA (API5:2023)",
          detail: `Lower-privileged accounts were able to invoke administrative routes: ${bflaVulns.map((r) => `[${r.method} ${r.targetPath}]`).join(", ")}. Enforce role-based access control (RBAC) middleware to verify required role tokens before executing administrative logic.`,
          impactedCount: bflaVulns.length,
          category: "Function-Level Authorization",
        });
      }

      const boplaVulns = confirmedAuthz.filter((r) => r.vulnerabilityType === "BOPLA_MASS_ASSIGNMENT");
      if (boplaVulns.length > 0) {
        adviceList.push({
          title: "Property-Level Authorization / Mass Assignment (API3:2023)",
          detail: `Privileged properties (e.g. role, is_admin) were injected and persisted on: ${boplaVulns.map((r) => `[${r.method} ${r.targetPath}]`).join(", ")}. Implement strict Data Transfer Object (DTO) whitelisting to ignore or reject unauthorized properties on update requests.`,
          impactedCount: boplaVulns.length,
          category: "Property-Level Authorization",
        });
      }
    }

    // 2. Authentication Vulnerabilities Remediation (Phase 3C-A)
    const vulnerableAuth = authTestResponse?.results.filter((r) => r.verdict === "VULNERABLE") || [];
    if (vulnerableAuth.length > 0) {
      const missingCredsVulns = vulnerableAuth.filter((r) => r.testType === "missing-credentials");
      if (missingCredsVulns.length > 0) {
        adviceList.push({
          title: "Unprotected Endpoints Allowing Unauthenticated Access (API2:2023)",
          detail: `The API allowed requests without credentials to succeed (HTTP 2xx) on endpoints declaring authentication requirements: ${missingCredsVulns.map((r) => `[${r.method} ${r.path}]`).join(", ")}. Implement server-side authentication middleware to reject unauthenticated requests with HTTP 401 Unauthorized.`,
          impactedCount: missingCredsVulns.length,
          category: "Authentication Security",
        });
      }

      const invalidCredsVulns = vulnerableAuth.filter((r) => r.testType === "invalid-credentials");
      if (invalidCredsVulns.length > 0) {
        adviceList.push({
          title: "Improper Credential Validation (API2:2023)",
          detail: `The API accepted corrupted or invalid credentials on: ${invalidCredsVulns.map((r) => `[${r.method} ${r.path}]`).join(", ")}. Ensure tokens, signatures, or keys are validated cryptographically against your identity store.`,
          impactedCount: invalidCredsVulns.length,
          category: "Authentication Security",
        });
      }
    }

    // 3. Contract Schema Violations Remediation (Phase 3B)
    const missingProps = allMismatches.filter((m) => m.message.includes("missing required property"));
    if (missingProps.length > 0) {
      adviceList.push({
        title: "Missing Required Properties in Response",
        detail: `The API response is missing properties marked 'required' in the OpenAPI schema. Either update backend serialization to include these fields or mark them as optional in the specification.`,
        impactedCount: missingProps.length,
        category: "Schema Alignment",
      });
    }

    const typeErrors = allMismatches.filter((m) => m.message.includes("must be") || m.message.includes("type"));
    if (typeErrors.length > 0) {
      adviceList.push({
        title: "Field Data Type Mismatch",
        detail: `Field values returned by the API do not match the expected JSON Schema primitives. Check ORM serialization formats.`,
        impactedCount: typeErrors.length,
        category: "Type Safety",
      });
    }

    const statusErrors = allMismatches.filter((m) => m.location === "response.status");
    if (statusErrors.length > 0) {
      adviceList.push({
        title: "Undocumented HTTP Status Codes Returned",
        detail: `The API returned HTTP status codes that are not documented in the responses section of the OpenAPI specification.`,
        impactedCount: statusErrors.length,
        category: "Contract Completeness",
      });
    }

    return adviceList;
  };

  const remediationAdvice = generateRemediationAdvice();

  // Export report generation
  const generateMarkdownReport = () => {
    return `# Spec to Code AI Audit & Assessment Report
**Target API:** ${targetBaseUrl}
**API Title:** ${specSummary?.title || "Unknown API"} (${specSummary?.version || "1.0.0"})
**Date:** ${new Date().toISOString()}

---

## Executive Summary
- **Functional Tests:** ${functionalTotal > 0 ? `${functionalPassed}/${functionalTotal} passed` : "Not executed"}
- **Contract Conformance Tests:** ${contractTotal > 0 ? `${contractPassed}/${contractTotal} passed` : "Not executed"}
- **Contract Schema Violations:** ${allMismatches.length} detected
- **Authentication Tests:** ${authTotal > 0 ? `${authSecure}/${authTotal} secure, ${authVulnerable} vulnerable` : "Not executed"}
- **Authorization & BOLA Tests:** ${authzTotal > 0 ? `${authzSecure}/${authzTotal} secure, ${authzConfirmed} confirmed BOLA/IDOR` : "Not executed"}
- **Input & Injection Security Tests:** ${inputTotal > 0 ? `${inputSecure}/${inputTotal} validated, ${inputConfirmed} confirmed vulnerabilities, ${inputPotential} potential anomalies` : "Not executed"}
- **Confirmed Security Vulnerabilities:** ${totalConfirmedVulns}
- **Security Testing Candidates:** ${securityCandidatesCount} opportunities identified
- **Transport / Connectivity Errors:** ${transportErrors}

---

## Input Security & Injection Findings (Phase 3D-A)
${
  !inputTestResponse || inputTestResponse.findings.length === 0
    ? "_No input security tests executed yet._"
    : inputTestResponse.findings
        .map(
          (f, idx) =>
            `### ${idx + 1}. [${f.outcome}] [${f.classification}] [${f.method}] ${f.path} (${f.inputName} - ${f.checkCategory})
- **Severity:** ${f.severity}
- **Confidence:** ${f.confidence}
- **Title:** ${f.title}
- **Description:** ${f.description}
- **Evidence:** ${f.evidence}
- **Remediation:** ${f.remediation}
`
        )
        .join("\n")
}

---

## Sensitive Data Exposure & Information Disclosure (Phase 3E-A)
${
  !disclosureTestResponse || disclosureTestResponse.findings.length === 0
    ? "_No sensitive data exposure tests executed yet._"
    : disclosureTestResponse.findings
        .map(
          (f, idx) =>
            `### ${idx + 1}. [${f.outcome}] [${f.method}] ${f.path} (${f.category})
- **Severity:** ${f.severity}
- **OWASP Category:** ${f.owaspCategory}
- **Description:** ${f.description}
- **Affected Field:** \`${f.affectedFieldPath}\`
- **Redacted Evidence:** \`${f.redactedEvidence}\`
- **Remediation:** ${f.remediation}
`
        )
        .join("\n")
}

---

## Unrestricted Resource Consumption Analysis (Phase 3F / OWASP API4:2023)
${
  !resourceTestResponse || resourceTestResponse.findings.length === 0
    ? "_No resource consumption tests executed yet._"
    : resourceTestResponse.findings
        .map(
          (f, idx) =>
            `### ${idx + 1}. [${f.outcome}] [${f.severity}] ${f.title}
- **Security Domain:** ${f.securityDomain}
- **Affected Operation:** [${f.affectedOperation.method}] ${f.affectedOperation.path}
- **Parameter / Header:** ${f.affectedParameterOrHeader || "N/A"}
- **OWASP Category:** ${f.owaspCategory}${f.cweId ? ` (${f.cweId})` : ""}
- **Description:** ${f.description}
- **Remediation:** ${f.remediation}
`
        )
        .join("\n")
}

---

## Security Misconfiguration Analysis (Phase 3E-B / OWASP API8:2023)
${
  !misconfigTestResponse || misconfigTestResponse.findings.length === 0
    ? "_No security misconfiguration tests executed yet._"
    : misconfigTestResponse.findings
        .map(
          (f, idx) =>
            `### ${idx + 1}. [${f.outcome}] [${f.severity}] ${f.title}
- **Security Domain:** ${f.securityDomain}
- **Affected Operation:** [${f.affectedOperation.method}] ${f.affectedOperation.path}
- **Directive / Header:** ${f.affectedHeaderOrDirective || "N/A"}
- **OWASP Category:** ${f.owaspCategory}${f.cweId ? ` (${f.cweId})` : ""}
- **Description:** ${f.description}
- **Remediation:** ${f.remediation}
`
        )
        .join("\n")
}

---

## Authorization & BOLA Security Findings (Phase 3C-B)
${
  !authzTestResponse || authzTestResponse.results.length === 0
    ? "_No authorization tests executed yet._"
    : authzTestResponse.results
        .map(
          (r, idx) =>
            `### ${idx + 1}. [${r.verdict}] [${r.method}] ${r.targetPath} (${r.vulnerabilityType})
- **Severity:** ${r.severity}
- **OWASP Category:** ${r.owaspCategory}
- **Description:** ${r.description}
- **Evidence:** ${r.evidence}
${r.exposedDataDetected ? `- **Exposed Data:** ${r.exposedDataDetected.join(", ")}` : ""}
- **Remediation:** ${r.remediation}
`
        )
        .join("\n")
}

---

## Authentication Security Findings (Phase 3C-A)
${
  !authTestResponse || authTestResponse.results.length === 0
    ? "_No authentication tests executed yet._"
    : authTestResponse.results
        .map(
          (r, idx) =>
            `### ${idx + 1}. [${r.verdict}] [${r.method}] ${r.path} (${r.testType})
- **Severity:** ${r.severity}
- **Description:** ${r.description}
- **Evidence:** ${r.evidence}
- **Remediation:** ${r.recommendation}
`
        )
        .join("\n")
}

---

## Contract Schema Violations (${allMismatches.length})
${
  allMismatches.length === 0
    ? "_No contract violations detected._"
    : allMismatches
        .map(
          (m, idx) =>
            `### ${idx + 1}. [${m.method}] ${m.path} (${m.severity.toUpperCase()})
- **Location:** \`${m.location}\`
- **Expected:** \`${JSON.stringify(m.expected)}\`
- **Actual:** \`${JSON.stringify(m.actual)}\`
- **Violation:** ${m.message}
`
        )
        .join("\n")
}

---
_Generated by Spec to Code AI — From Natural Language to Intelligent Software._
`;
  };

  const handleCopyReport = async () => {
    const md = generateMarkdownReport();
    await navigator.clipboard.writeText(md);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadReport = () => {
    const md = generateMarkdownReport();
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `spec-to-code-ai-audit-report-${Date.now()}.md`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadJsonReport = () => {
    const data = {
      targetBaseUrl,
      specSummary,
      summary: {
        functional: functionalResponse?.summary || null,
        contract: contractResponse?.summary || null,
        authentication: authTestResponse?.summary || null,
        authorization: authzTestResponse?.summary || null,
        inputSecurity: inputTestResponse?.summary || null,
        disclosure: disclosureTestResponse?.summary || null,
        misconfiguration: misconfigTestResponse?.summary || null,
        resourceConsumption: resourceTestResponse?.summary || null,
        confirmedVulnerabilities: totalConfirmedVulns,
        securityCandidatesCount,
        transportErrors,
      },
      inputSecurityFindings: inputTestResponse?.findings || [],
      disclosureFindings: disclosureTestResponse?.findings || [],
      misconfigurationFindings: misconfigTestResponse?.findings || [],
      resourceFindings: resourceTestResponse?.findings || [],
      authorizationResults: authzTestResponse?.results || [],
      authenticationResults: authTestResponse?.results || [],
      contractMismatches: allMismatches,
      remediationAdvice,
      generatedAt: new Date().toISOString(),
    };
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `spec-to-code-ai-audit-report-${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* ── TOP EXECUTIVE SUMMARY CARDS ─────────────────────────────────────── */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        <div className="p-3.5 rounded-xl border border-[#263247] bg-[#111827]">
          <div className="text-[11px] font-medium text-[#94A3B8]">Functional Passes</div>
          <div className="mt-1 flex items-baseline gap-1.5">
            <span className="text-xl font-bold font-mono text-[#22C55E]">{functionalPassed}</span>
            <span className="text-xs text-[#94A3B8] font-mono">/ {functionalTotal}</span>
          </div>
          <div className="text-[10px] text-[#94A3B8] mt-1">CRUD &amp; Chained Suites</div>
        </div>

        <div className="p-3.5 rounded-xl border border-[#263247] bg-[#111827]">
          <div className="text-[11px] font-medium text-[#94A3B8]">Contract Conformance</div>
          <div className="mt-1 flex items-baseline gap-1.5">
            <span className="text-xl font-bold font-mono text-[#22D3EE]">{contractPassed}</span>
            <span className="text-xs text-[#94A3B8] font-mono">/ {contractTotal}</span>
          </div>
          <div className="text-[10px] text-[#94A3B8] mt-1">OpenAPI Schema Check</div>
        </div>

        <div className="p-3.5 rounded-xl border border-[#263247] bg-[#111827]">
          <div className="text-[11px] font-medium text-[#94A3B8]">Contract Violations</div>
          <div className="mt-1 text-xl font-bold font-mono text-[#F59E0B]">{allMismatches.length}</div>
          <div className="text-[10px] text-[#94A3B8] mt-1">Exact schema mismatches</div>
        </div>

        <div
          className={`p-3.5 rounded-xl border ${
            totalConfirmedVulns > 0
              ? "border-[#EF4444]/60 bg-[#EF4444]/10"
              : "border-[#22C55E]/30 bg-[#22C55E]/10"
          }`}
        >
          <div className="text-[11px] font-semibold text-[#F8FAFC]">Confirmed Vulns</div>
          <div
            className={`mt-1 text-xl font-bold font-mono ${
              totalConfirmedVulns > 0 ? "text-[#EF4444]" : "text-[#22C55E]"
            }`}
          >
            {totalConfirmedVulns}
          </div>
          <div className="text-[10px] text-[#94A3B8] mt-1">
            Empirical detections
          </div>
        </div>

        <div className="p-3.5 rounded-xl border border-[#263247] bg-[#111827]">
          <div className="text-[11px] font-medium text-[#94A3B8]">Security Candidates</div>
          <div className="mt-1 text-xl font-bold font-mono text-[#6366F1]">{securityCandidatesCount}</div>
          <div className="text-[10px] text-[#94A3B8] mt-1">Spec test opportunities</div>
        </div>

        <div className="p-3.5 rounded-xl border border-[#263247] bg-[#111827]">
          <div className="text-[11px] font-medium text-[#94A3B8]">Transport Errors</div>
          <div className="mt-1 text-xl font-bold font-mono text-[#94A3B8]">{transportErrors}</div>
          <div className="text-[10px] text-[#94A3B8] mt-1">Network / socket failures</div>
        </div>
      </div>

      {/* ── REAL SEVERITY DISTRIBUTION CHART ────────────────────────────────── */}
      <div className="rounded-xl border border-[#263247] bg-[#111827] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#F8FAFC]">
              Empirical Severity Distribution
            </h3>
            <p className="text-[11px] text-[#94A3B8]">
              Calculated directly from executed security scans ({totalSeverityFindings} actionable findings recorded)
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono">
            <span className="text-red-300">CRIT: {severityCounts.CRITICAL}</span>
            <span className="text-rose-300">HIGH: {severityCounts.HIGH}</span>
            <span className="text-amber-300">MED: {severityCounts.MEDIUM}</span>
            <span className="text-blue-300">LOW: {severityCounts.LOW}</span>
            <span className="text-slate-400">INFO: {severityCounts.INFO}</span>
          </div>
        </div>

        <div className="h-3 w-full rounded-full bg-[#090D18] border border-[#263247] overflow-hidden flex">
          {totalSeverityFindings > 0 ? (
            <>
              {severityCounts.CRITICAL > 0 && (
                <div
                  style={{ width: `${(severityCounts.CRITICAL / totalSeverityFindings) * 100}%` }}
                  className="bg-red-800 h-full"
                  title={`Critical: ${severityCounts.CRITICAL}`}
                />
              )}
              {severityCounts.HIGH > 0 && (
                <div
                  style={{ width: `${(severityCounts.HIGH / totalSeverityFindings) * 100}%` }}
                  className="bg-rose-500 h-full"
                  title={`High: ${severityCounts.HIGH}`}
                />
              )}
              {severityCounts.MEDIUM > 0 && (
                <div
                  style={{ width: `${(severityCounts.MEDIUM / totalSeverityFindings) * 100}%` }}
                  className="bg-amber-500 h-full"
                  title={`Medium: ${severityCounts.MEDIUM}`}
                />
              )}
              {severityCounts.LOW > 0 && (
                <div
                  style={{ width: `${(severityCounts.LOW / totalSeverityFindings) * 100}%` }}
                  className="bg-blue-500 h-full"
                  title={`Low: ${severityCounts.LOW}`}
                />
              )}
              {severityCounts.INFO > 0 && (
                <div
                  style={{ width: `${(severityCounts.INFO / totalSeverityFindings) * 100}%` }}
                  className="bg-slate-600 h-full"
                  title={`Info: ${severityCounts.INFO}`}
                />
              )}
            </>
          ) : (
            <div className="w-full h-full bg-[#182235]" />
          )}
        </div>
      </div>

      {/* ── SECURITY STATUS BANNER (REALITY ENFORCEMENT) ────────────────────── */}
      <div className="p-3.5 rounded-xl border border-[#263247] bg-[#111827] text-[#F8FAFC] flex items-start gap-3">
        <ShieldCheck className="w-5 h-5 text-[#22D3EE] shrink-0 mt-0.5" />
        <div className="text-xs space-y-0.5">
          <div className="font-semibold text-[#F8FAFC]">
            Empirical Results Only: No Simulated Scores or Fabricated Vulnerabilities
          </div>
          <p className="text-[#94A3B8]">
            {totalConfirmedVulns > 0
              ? `${totalConfirmedVulns} confirmed security vulnerabilities detected via empirical differential testing.`
              : "Zero confirmed vulnerabilities. All reported metrics are derived strictly from real test executions against your API."}
          </p>
        </div>
      </div>

      {/* ── REPORT SUB-TABS ─────────────────────────────────────────────────── */}
      <div className="flex items-center justify-between border-b border-[#263247] pb-2 overflow-x-auto">
        <div className="flex items-center gap-1.5">
          <button
            onClick={() => setActiveReportTab("contract")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "contract"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <FileText className="w-3.5 h-3.5" />
            Contract Violations ({allMismatches.length})
          </button>

          <button
            onClick={() => setActiveReportTab("resource")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "resource"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <Gauge className="w-3.5 h-3.5 text-[#22D3EE]" />
            Resource Consumption ({resourceTotal})
          </button>

          <button
            onClick={() => setActiveReportTab("authz")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "authz"
                ? "bg-blue-600 text-white"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <Users className="w-3.5 h-3.5 text-purple-400" />
            Authorization & BOLA ({authzTotal})
          </button>

          <button
            onClick={() => setActiveReportTab("input")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "input"
                ? "bg-rose-600 text-white"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <Terminal className="w-3.5 h-3.5 text-rose-400" />
            Input &amp; Injection ({inputTotal})
          </button>

          <button
            onClick={() => setActiveReportTab("misconfig")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "misconfig"
                ? "bg-amber-600 text-white"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
            Misconfiguration ({misconfigTotal})
          </button>

          <button
            onClick={() => setActiveReportTab("disclosure")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "disclosure"
                ? "bg-indigo-600 text-white"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <Key className="w-3.5 h-3.5 text-indigo-400" />
            Sensitive Data ({disclosureTotal})
          </button>

          <button
            onClick={() => setActiveReportTab("auth")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "auth"
                ? "bg-blue-600 text-white"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <Lock className="w-3.5 h-3.5 text-emerald-400" />
            Auth Security ({authTotal})
          </button>

          <button
            onClick={() => setActiveReportTab("remediation")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "remediation"
                ? "bg-blue-600 text-white"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <AlertCircle className="w-3.5 h-3.5" />
            Remediation Guidance ({remediationAdvice.length})
          </button>

          <button
            onClick={() => setActiveReportTab("functional")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "functional"
                ? "bg-blue-600 text-white"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <CheckCircle2 className="w-3.5 h-3.5" />
            Functional Results ({functionalTotal})
          </button>

          <button
            onClick={() => setActiveReportTab("security")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "security"
                ? "bg-blue-600 text-white"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            Security Candidates ({securityCandidatesCount})
          </button>

          <button
            onClick={() => setActiveReportTab("export")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 whitespace-nowrap ${
              activeReportTab === "export"
                ? "bg-blue-600 text-white"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <Download className="w-3.5 h-3.5" />
            Export Report
          </button>
        </div>
      </div>

      {/* ── TAB 1: CONTRACT VIOLATIONS WITH EXACT PATHS ────────────────────── */}
      {activeReportTab === "contract" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Contract Schema Mismatches ({allMismatches.length})
            </h4>
            <span className="text-[11px] text-slate-500">
              Evaluated against OpenAPI 3.0 / 3.1 specification schemas
            </span>
          </div>

          {allMismatches.length === 0 ? (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-900/30">
              <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto mb-2" />
              <h4 className="text-sm font-medium text-slate-200">Zero Contract Violations</h4>
              <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
                All executed contract tests conformed fully to the documented OpenAPI specification schemas and status codes.
              </p>
            </div>
          ) : (
            <div className="space-y-2">
              {allMismatches.map((mismatch, idx) => (
                <div
                  key={idx}
                  className="p-3.5 rounded-xl border border-rose-950/80 bg-rose-950/20 text-xs space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <MethodBadge method={mismatch.method as any} />
                      <span className="font-mono text-slate-200 font-medium">{mismatch.path}</span>
                      <span className="text-[11px] font-mono text-slate-400">
                        (HTTP {mismatch.httpStatus ?? "None"})
                      </span>
                    </div>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase font-bold bg-rose-900/60 text-rose-300 border border-rose-700/60">
                      {mismatch.severity}
                    </span>
                  </div>

                  <div className="bg-slate-950/80 p-2.5 rounded-lg border border-slate-800 font-mono text-[11px] space-y-1">
                    <div className="flex items-center gap-1.5 text-rose-300">
                      <span className="text-slate-500">Location:</span>
                      <span className="font-semibold underline decoration-rose-500">{mismatch.location}</span>
                    </div>
                    <div className="text-slate-300">{mismatch.message}</div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1 text-[10px] border-t border-slate-800/60">
                      <div>
                        <span className="text-slate-500">Expected: </span>
                        <code className="text-emerald-300">{JSON.stringify(mismatch.expected)}</code>
                      </div>
                      <div>
                        <span className="text-slate-500">Actual: </span>
                        <code className="text-rose-400">{JSON.stringify(mismatch.actual)}</code>
                      </div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── TAB: RESOURCE CONSUMPTION FINDINGS (PHASE 3F) ── */}
      {activeReportTab === "resource" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-[#94A3B8]">
              Resource Consumption Security Findings ({resourceTotal})
            </h4>
            <span className="text-[11px] text-[#22D3EE] font-mono">
              {resourceConfirmed} Confirmed · {resourceSuspicious} Suspicious
            </span>
          </div>

          {!resourceTestResponse || resourceTestResponse.findings.length === 0 ? (
            <div className="p-8 text-center rounded-xl border border-[#263247] bg-[#111827]">
              <Gauge className="w-8 h-8 text-[#94A3B8] mx-auto mb-2" />
              <h4 className="text-sm font-medium text-[#F8FAFC]">No Resource Consumption Scans Executed</h4>
              <p className="text-xs text-[#94A3B8] mt-1 max-w-md mx-auto mb-3">
                Run the Resource Consumption scanner in Security Scanner to evaluate rate limiting, pagination bounds, payload constraints, and expensive operations.
              </p>
              {onNavigateToTab && (
                <button
                  onClick={() => onNavigateToTab("security")}
                  className="px-3 py-1.5 rounded-lg bg-[#6366F1] hover:bg-[#5558E6] text-white text-xs font-medium"
                >
                  Go to Security Scanner
                </button>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              {resourceTestResponse.findings.map((f) => (
                <div
                  key={f.id}
                  className="p-3.5 rounded-xl border border-[#263247] bg-[#111827] text-xs space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <ResourceOutcomeBadge outcome={f.outcome} />
                      <SeverityBadge severity={f.severity} />
                      <MethodBadge method={f.affectedOperation.method} />
                      <span className="font-mono text-[#F8FAFC] font-semibold">{f.affectedOperation.path}</span>
                    </div>
                    <span className="text-[#94A3B8] text-[11px] font-mono">{f.securityDomain}</span>
                  </div>
                  <p className="font-semibold text-[#F8FAFC]">{f.title}</p>
                  <p className="text-[#94A3B8] leading-relaxed">{f.description}</p>
                  <div className="p-2.5 rounded bg-[#090D18] border border-[#263247] text-[11px] text-[#22D3EE]">
                    <strong>Remediation:</strong> {f.remediation}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── TAB: SECURITY MISCONFIGURATION FINDINGS (PHASE 3E-B) ── */}
      {activeReportTab === "misconfig" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Security Misconfiguration Findings ({misconfigTotal})
            </h4>
            <span className="text-[11px] text-amber-400 font-mono">
              {misconfigConfirmed} Confirmed • {misconfigSuspicious} Suspicious • {misconfigClean} Clean
            </span>
          </div>

          {!misconfigTestResponse || misconfigTestResponse.findings.length === 0 ? (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-900/30">
              <ShieldAlert className="w-8 h-8 text-slate-500 mx-auto mb-2" />
              <h4 className="text-sm font-medium text-slate-200">No Security Misconfiguration Tests Executed</h4>
              <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto mb-3">
                Run the Security Misconfiguration scanner in the Security Scanner tab to audit CORS policies, security headers, cookies, cache boundaries, and transport security.
              </p>
              {onNavigateToTab && (
                <button
                  onClick={() => onNavigateToTab("security")}
                  className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-medium"
                >
                  Go to Security Scanner
                </button>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              {misconfigTestResponse.findings.map((f) => (
                <div
                  key={f.id}
                  className={`p-3.5 rounded-xl border text-xs space-y-2 ${
                    f.outcome === "CONFIRMED_VULNERABILITY"
                      ? "border-rose-700/80 bg-rose-950/20 shadow-lg shadow-rose-950/40"
                      : f.outcome === "SUSPICIOUS_INDICATOR"
                      ? "border-amber-700/60 bg-amber-950/20"
                      : f.outcome === "SECURITY_RECOMMENDATION"
                      ? "border-blue-700/60 bg-blue-950/20"
                      : "border-slate-800 bg-slate-900/60"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <MisconfigOutcomeBadge outcome={f.outcome} />
                      <SeverityBadge severity={f.severity} />
                      <MethodBadge method={f.affectedOperation.method} />
                      <span className="font-mono text-slate-200 font-semibold">{f.affectedOperation.path}</span>
                    </div>
                    <span className="text-amber-400 text-[11px] font-mono">
                      {f.securityDomain}
                    </span>
                  </div>

                  <p className="text-slate-300 leading-relaxed font-medium">{f.title}</p>
                  <p className="text-slate-400 leading-relaxed">{f.description}</p>

                  <div className="p-2 rounded bg-slate-950/80 border border-slate-800 font-mono text-[11px] space-y-1">
                    {f.affectedHeaderOrDirective && (
                      <div className="text-slate-400">
                        <span className="text-slate-500">Directive / Header:</span>{" "}
                        <code className="text-amber-300">{f.affectedHeaderOrDirective}</code>
                      </div>
                    )}
                    {f.evidence?.evidenceNotes && (
                      <div className="text-rose-300/90 space-y-0.5">
                        {f.evidence.evidenceNotes.map((note, nIdx) => (
                          <div key={nIdx}>• {note}</div>
                        ))}
                      </div>
                    )}
                    <div className="text-slate-500 text-[10px]">
                      {f.owaspCategory} {f.cweId ? `• ${f.cweId}` : ""}
                    </div>
                  </div>

                  {f.remediation && (
                    <div className="p-2.5 rounded bg-slate-950/80 border border-slate-800 text-[11px] text-amber-300">
                      <strong>Remediation:</strong> {f.remediation}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {activeReportTab === "disclosure" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Sensitive Data Exposure & Information Disclosure ({disclosureTotal})
            </h4>
            <span className="text-[11px] text-indigo-400 font-mono">
              {disclosureConfirmed} Confirmed • {disclosurePotential} Indicators • {disclosureSecure} Clean
            </span>
          </div>

          {!disclosureTestResponse || disclosureTestResponse.findings.length === 0 ? (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-900/30">
              <Key className="w-8 h-8 text-slate-500 mx-auto mb-2" />
              <h4 className="text-sm font-medium text-slate-200">No Sensitive Data Exposure Tests Executed</h4>
              <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto mb-3">
                Run the Sensitive Data & Information Disclosure scanner in the Security Scanner tab to detect credential leaks, PII exposure, excessive data, and error disclosure.
              </p>
              {onNavigateToTab && (
                <button
                  onClick={() => onNavigateToTab("security")}
                  className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium"
                >
                  Go to Security Scanner
                </button>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              {disclosureTestResponse.findings.map((f) => (
                <div
                  key={f.id}
                  className={`p-3.5 rounded-xl border text-xs space-y-2 ${
                    f.outcome === "CONFIRMED_UNAUTHORIZED_DISCLOSURE"
                      ? "border-rose-700/80 bg-rose-950/20 shadow-lg shadow-rose-950/40"
                      : f.outcome === "INFORMATION_DISCLOSURE"
                      ? "border-amber-700/60 bg-amber-950/20"
                      : f.outcome === "SENSITIVE_DATA_INDICATOR"
                      ? "border-yellow-700/60 bg-yellow-950/20"
                      : "border-slate-800 bg-slate-900/60"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <DisclosureOutcomeBadge outcome={f.outcome} />
                      <SeverityBadge severity={f.severity} />
                      <MethodBadge method={f.method} />
                      <span className="font-mono text-slate-200 font-semibold">{f.path}</span>
                    </div>
                    <span className="text-indigo-400 text-[11px] font-mono">
                      {f.category}
                    </span>
                  </div>

                  <p className="text-slate-300 leading-relaxed">{f.description}</p>

                  <div className="p-2 rounded bg-slate-950/80 border border-slate-800 font-mono text-[11px] space-y-1">
                    <div className="text-slate-400">
                      <span className="text-slate-500">Affected Field:</span>{" "}
                      <code className="text-indigo-300">{f.affectedFieldPath}</code>
                    </div>
                    <div className="text-rose-300/90">
                      <strong>Redacted Evidence:</strong> {f.redactedEvidence}
                    </div>
                    <div className="text-slate-500 text-[10px]">
                      {f.owaspCategory} • Context: {f.authContextUsed || "Default"} • HTTP {f.responseStatusCode ?? "ERR"}
                    </div>
                  </div>

                  {f.remediation && (
                    <div className="p-2.5 rounded bg-slate-950/80 border border-slate-800 text-[11px] text-blue-300">
                      <strong>Remediation:</strong> {f.remediation}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── TAB 2: AUTHORIZATION & BOLA/IDOR FINDINGS (PHASE 3C-B) ─────────── */}
      {activeReportTab === "authz" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Authorization & BOLA / IDOR Findings ({authzTotal})
            </h4>
            <span className="text-[11px] text-purple-400 font-mono">OWASP API1:2023 & API5:2023</span>
          </div>

          {!authzTestResponse || authzTestResponse.results.length === 0 ? (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-900/30">
              <Users className="w-8 h-8 text-slate-500 mx-auto mb-2" />
              <h4 className="text-sm font-medium text-slate-200">No Authorization Tests Run</h4>
              <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto mb-3">
                Run cross-tenant differential tests in the Security Scanner tab to detect BOLA, BFLA, and BOPLA vulnerabilities.
              </p>
              {onNavigateToTab && (
                <button
                  onClick={() => onNavigateToTab("security")}
                  className="px-3 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 text-white text-xs font-medium"
                >
                  Go to Security Scanner
                </button>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              {authzTestResponse.results.map((res) => (
                <div
                  key={res.id}
                  className={`p-3.5 rounded-xl border text-xs space-y-2 ${
                    res.verdict === "CONFIRMED"
                      ? "border-rose-700/80 bg-rose-950/20 shadow-lg shadow-rose-950/40"
                      : res.verdict === "POTENTIAL"
                      ? "border-amber-700/60 bg-amber-950/20"
                      : "border-slate-800 bg-slate-900/60"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <AuthzVerdictBadge verdict={res.verdict} />
                      <SeverityBadge severity={res.severity} />
                      <MethodBadge method={res.method} />
                      <span className="font-mono text-slate-200 font-semibold">{res.targetPath}</span>
                    </div>
                    <span className="text-purple-400 text-[11px] font-mono">
                      {res.vulnerabilityType}
                    </span>
                  </div>

                  <p className="text-slate-300 leading-relaxed">{res.description}</p>
                  <p className="text-slate-400 font-mono text-[11px]">{res.evidence}</p>

                  {res.exposedDataDetected && res.exposedDataDetected.length > 0 && (
                    <div className="p-2 rounded bg-rose-950/40 border border-rose-800 text-[11px] text-rose-300">
                      <strong>Exposed Data:</strong> {res.exposedDataDetected.join(", ")}
                    </div>
                  )}

                  {res.remediation && (
                    <div className="p-2.5 rounded bg-slate-950/80 border border-slate-800 text-[11px] text-blue-300">
                      <strong>Remediation:</strong> {res.remediation}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── TAB: INPUT & INJECTION SECURITY FINDINGS (PHASE 3D-A) ───────────── */}
      {activeReportTab === "input" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Input Security & Injection Findings ({inputTotal})
            </h4>
            <span className="text-[11px] text-rose-400 font-mono">
              {inputConfirmed} Confirmed • {inputPotential} Potential • {inputSecure} Validated
            </span>
          </div>

          {!inputTestResponse || inputTestResponse.findings.length === 0 ? (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-900/30">
              <Terminal className="w-8 h-8 text-slate-500 mx-auto mb-2" />
              <h4 className="text-sm font-medium text-slate-200">No Input Security Tests Executed</h4>
              <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto mb-3">
                Run the Injection & Input Security suite in the Security Scanner tab to test for SQLi, NoSQLi, type confusion, and boundary violations.
              </p>
              {onNavigateToTab && (
                <button
                  onClick={() => onNavigateToTab("security")}
                  className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-medium"
                >
                  Go to Security Scanner
                </button>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              {inputTestResponse.findings.map((f) => (
                <div
                  key={f.id}
                  className={`p-3.5 rounded-xl border text-xs space-y-2 ${
                    f.outcome === "CONFIRMED"
                      ? "border-rose-700/80 bg-rose-950/20 shadow-lg shadow-rose-950/40"
                      : f.outcome === "POTENTIAL"
                      ? "border-amber-700/60 bg-amber-950/20"
                      : "border-slate-800 bg-slate-900/60"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <InputOutcomeBadge outcome={f.outcome} />
                      <InputClassificationBadge classification={f.classification} />
                      <SeverityBadge severity={f.severity} />
                      <MethodBadge method={f.method} />
                      <span className="font-mono text-slate-200 font-semibold">{f.path}</span>
                      <span className="text-rose-400 font-mono">[{f.inputName}]</span>
                    </div>
                    <span className="text-slate-400 text-[11px] font-mono">
                      {f.checkCategory}
                    </span>
                  </div>

                  <p className="text-slate-300 leading-relaxed">{f.description}</p>
                  <div className="p-2 rounded bg-slate-950/80 border border-slate-800 font-mono text-[11px] text-rose-300/90">
                    <strong>Evidence:</strong> {f.evidence}
                  </div>
                  {f.remediation && (
                    <div className="p-2.5 rounded bg-slate-950/80 border border-slate-800 text-[11px] text-blue-300">
                      <strong>Remediation:</strong> {f.remediation}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── TAB 3: AUTHENTICATION SECURITY FINDINGS (PHASE 3C-A) ─────────────── */}
      {activeReportTab === "auth" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Authentication Security Assessment Results ({authTotal})
            </h4>
            <span className="text-[11px] text-emerald-400 font-mono">OWASP API2:2023 Enforcement</span>
          </div>

          {!authTestResponse || authTestResponse.results.length === 0 ? (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-900/30">
              <Lock className="w-8 h-8 text-slate-500 mx-auto mb-2" />
              <h4 className="text-sm font-medium text-slate-200">No Authentication Tests Run</h4>
              <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto mb-3">
                Run missing and invalid credential checks in the Security Scanner tab to evaluate authentication enforcement.
              </p>
            </div>
          ) : (
            <div className="space-y-2">
              {authTestResponse.results.map((res) => (
                <div
                  key={res.id}
                  className={`p-3.5 rounded-xl border text-xs space-y-2 ${
                    res.verdict === "VULNERABLE"
                      ? "border-rose-700/80 bg-rose-950/20"
                      : "border-slate-800 bg-slate-900/60"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <AuthVerdictBadge verdict={res.verdict} />
                      <SeverityBadge severity={res.severity} />
                      <MethodBadge method={res.method} />
                      <span className="font-mono text-slate-200 font-semibold">{res.path}</span>
                    </div>
                    <span className="text-slate-400 text-[11px] font-mono">
                      Base: HTTP {res.baselineStatus ?? "ERR"} → Probe: HTTP {res.probeStatus ?? "ERR"}
                    </span>
                  </div>

                  <p className="text-slate-300 leading-relaxed">{res.description}</p>
                  <p className="text-slate-400 font-mono text-[11px]">{res.evidence}</p>

                  {res.recommendation && (
                    <div className="p-2 rounded bg-slate-950/80 border border-slate-800 text-[11px] text-blue-300">
                      <strong>Remediation:</strong> {res.recommendation}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── TAB 4: REMEDIATION GUIDANCE ─────────────────────────────────────── */}
      {activeReportTab === "remediation" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Automated Remediation Guidelines ({remediationAdvice.length})
            </h4>
            <span className="text-[11px] text-slate-500">
              Generated from detected schema and security findings
            </span>
          </div>

          {remediationAdvice.length === 0 ? (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-900/30">
              <ShieldCheck className="w-8 h-8 text-emerald-400 mx-auto mb-2" />
              <h4 className="text-sm font-medium text-slate-200">No Remediation Necessary</h4>
              <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
                No contract violations or security anomalies were identified in recent test runs.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {remediationAdvice.map((advice, idx) => (
                <div
                  key={idx}
                  className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 text-xs space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <h5 className="font-semibold text-slate-200 flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 text-amber-400" />
                      {advice.title}
                    </h5>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 border border-slate-700">
                      {advice.category} • {advice.impactedCount} occurrences
                    </span>
                  </div>
                  <p className="text-slate-300 leading-relaxed pl-6">{advice.detail}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── TAB 5: FUNCTIONAL RESULTS ───────────────────────────────────────── */}
      {activeReportTab === "functional" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Functional Test Execution Summary ({functionalTotal})
            </h4>
            <span className="text-[11px] text-slate-500">Phase 3A End-to-End Suite</span>
          </div>

          {!functionalResponse || functionalResponse.results.length === 0 ? (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-900/30">
              <Info className="w-8 h-8 text-slate-500 mx-auto mb-2" />
              <h4 className="text-sm font-medium text-slate-200">No Functional Tests Executed</h4>
              <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto mb-3">
                Run a sequential CRUD suite or custom request in the Functional Testing tab to view execution results here.
              </p>
            </div>
          ) : (
            <div className="space-y-2">
              {functionalResponse.results.map((r, idx) => (
                <div
                  key={idx}
                  className="p-3 rounded-xl border border-slate-800 bg-slate-900/60 flex items-center justify-between gap-3 text-xs"
                >
                  <div className="flex items-center gap-3">
                    <StatusBadge status={r.status} />
                    <MethodBadge method={r.method} />
                    <div>
                      <div className="font-mono text-slate-200">{r.name}</div>
                      <div className="text-[11px] text-slate-500 font-mono truncate">{r.url}</div>
                    </div>
                  </div>
                  <div className="flex items-center gap-3 shrink-0 font-mono text-right text-[11px]">
                    <span className="text-slate-400">{r.durationMs}ms</span>
                    <span className="text-slate-300">HTTP {r.httpStatus ?? "None"}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── TAB 6: SECURITY CANDIDATES ──────────────────────────────────────── */}
      {activeReportTab === "security" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Identified Security Assessment Opportunities ({securityCandidatesCount})
            </h4>
            <span className="text-[11px] text-purple-400 font-mono">Specification Analysis</span>
          </div>

          <div className="space-y-2">
            {testPlan?.securityOpportunities?.map((opp, idx) => (
              <div
                key={idx}
                className="p-3.5 rounded-xl border border-slate-800 bg-slate-900/60 text-xs space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <OriginBadge origin="SECURITY_CANDIDATE" />
                    <MethodBadge method={opp.method} />
                    <span className="font-mono text-slate-200 font-semibold">{opp.path}</span>
                    <span className="text-slate-400">• {opp.title}</span>
                  </div>
                  <span className="text-[10px] font-mono text-purple-400 bg-purple-950/60 border border-purple-800/40 px-2 py-0.5 rounded">
                    {opp.owaspCategory}
                  </span>
                </div>
                <p className="text-slate-400 text-[11px] pl-2 border-l border-slate-700">
                  {opp.relevance}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── TAB 7: EXPORT REPORT ────────────────────────────────────────────── */}
      {activeReportTab === "export" && (
        <div className="space-y-4">
          <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-3">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-300">
              Export Audit & Assessment Findings
            </h4>
            <p className="text-xs text-slate-400">
              Download complete, evidence-based reports containing functional test passes, contract violations with exact JSON paths, authentication findings, and BOLA/authorization results.
            </p>

            <div className="flex flex-wrap gap-2 pt-2">
              <button
                onClick={handleCopyReport}
                className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium flex items-center gap-2"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? "Copied Markdown!" : "Copy as Markdown"}
              </button>

              <button
                onClick={handleDownloadReport}
                className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium flex items-center gap-2"
              >
                <Download className="w-3.5 h-3.5" />
                Download Report (.md)
              </button>

              <button
                onClick={handleDownloadJsonReport}
                className="px-3.5 py-2 rounded-lg bg-purple-600 hover:bg-purple-500 text-white text-xs font-medium flex items-center gap-2"
              >
                <Code2 className="w-3.5 h-3.5" />
                Download Raw JSON (.json)
              </button>
            </div>
          </div>

          <div className="p-4 rounded-xl border border-slate-800 bg-slate-950 font-mono text-[11px] text-slate-400 max-h-96 overflow-y-auto space-y-1">
            <div className="text-slate-500 mb-2">// Report Markdown Preview</div>
            <pre className="whitespace-pre-wrap">{generateMarkdownReport()}</pre>
          </div>
        </div>
      )}
    </div>
  );
}
