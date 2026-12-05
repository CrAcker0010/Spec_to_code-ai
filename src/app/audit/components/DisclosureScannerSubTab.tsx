"use client";

import React, { useState, useMemo } from "react";
import {
  FileText,
  Key,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Play,
  CheckSquare,
  Square,
  ChevronDown,
  ChevronUp,
  Filter,
  Info,
  Clock,
  Layers,
  Eye,
  Lock,
} from "lucide-react";
import type { OpenApiSpecSummary } from "@/lib/contract/types";
import type {
  DisclosureScanRequest,
  DisclosureScanResponse,
  SensitiveDataCategory,
  DisclosureSecurityFinding,
  DisclosureOutcome,
  DisclosureTargetEndpoint,
} from "@/lib/security/disclosure-types";
import { generatePlannedDisclosureChecks } from "@/lib/security/disclosure-signatures";
import {
  MethodBadge,
  DisclosureOutcomeBadge,
  SeverityBadge,
  CheckReadinessBadge,
} from "./Badges";

interface DisclosureScannerSubTabProps {
  baseUrl: string;
  specSummary: OpenApiSpecSummary | null;
  disclosureTestResponse?: DisclosureScanResponse | null;
  onRunDisclosureTests?: (request: DisclosureScanRequest) => Promise<void>;
  disclosureTestingRunning?: boolean;
  onNavigateToDiscovery?: () => void;
}

const DISCLOSURE_CATEGORIES: { id: SensitiveDataCategory; label: string; desc: string }[] = [
  {
    id: "PASSWORD_OR_HASH",
    label: "Passwords & Password Hashes",
    desc: "Plaintext passwords, bcrypt ($2a$), argon2, md5, and sha256 hashes",
  },
  {
    id: "API_KEY",
    label: "API Keys & Service Credentials",
    desc: "AWS, Stripe (sk_live), GitHub tokens, and generic service API keys",
  },
  {
    id: "ACCESS_TOKEN",
    label: "Access Tokens & JWTs",
    desc: "Bearer tokens, OAuth refresh tokens, and serialized JWT signatures",
  },
  {
    id: "PRIVATE_KEY",
    label: "Private Cryptographic Keys",
    desc: "PEM headers, RSA/EC private keys, and SSH private keys",
  },
  {
    id: "DATABASE_CONNECTION",
    label: "Database Connection URIs",
    desc: "postgres://, mongodb://, mysql://, redis:// strings with credentials",
  },
  {
    id: "PII_PERSONAL_DATA",
    label: "PII & Government Identifiers",
    desc: "US Social Security Numbers (SSN), national IDs, and identity records",
  },
  {
    id: "FINANCIAL_DATA",
    label: "Credit Cards & Financial PANs",
    desc: "Visa, Mastercard, Amex PAN numbers verified with Luhn checksum algorithm",
  },
  {
    id: "EXCESSIVE_PROPERTY",
    label: "Excessive Data Exposure",
    desc: "Properties returned that violate declared schemas or visibility policies",
  },
  {
    id: "ERROR_DEBUG_DISCLOSURE",
    label: "Internal Stack Traces & Debug Leaks",
    desc: "Unhandled server stack traces, database syntax errors, and runtime leaks",
  },
];

export function DisclosureScannerSubTab({
  baseUrl,
  specSummary,
  disclosureTestResponse,
  onRunDisclosureTests,
  disclosureTestingRunning = false,
  onNavigateToDiscovery,
}: DisclosureScannerSubTabProps) {
  // Category selection
  const [selectedCategories, setSelectedCategories] = useState<SensitiveDataCategory[]>([
    "PASSWORD_OR_HASH",
    "API_KEY",
    "ACCESS_TOKEN",
    "PRIVATE_KEY",
    "DATABASE_CONNECTION",
    "PII_PERSONAL_DATA",
    "FINANCIAL_DATA",
    "EXCESSIVE_PROPERTY",
    "ERROR_DEBUG_DISCLOSURE",
  ]);

  // Context controls
  const [includeUnauthenticated, setIncludeUnauthenticated] = useState(true);
  const [includePrimaryUser, setIncludePrimaryUser] = useState(true);
  const [primaryToken, setPrimaryToken] = useState("token_user_primary_123");
  const [budgetLimit, setBudgetLimit] = useState(100);
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>(null);
  const [filterOutcome, setFilterOutcome] = useState<"ALL" | DisclosureOutcome>("ALL");
  const [showPlannedChecks, setShowPlannedChecks] = useState(false);

  // Derive target endpoints from OpenAPI operations
  const operations = specSummary?.operations || [];
  const discoveredTargets = useMemo<DisclosureTargetEndpoint[]>(() => {
    return operations.map((op) => {
      const isAuthRoute =
        op.path.toLowerCase().includes("auth") ||
        op.path.toLowerCase().includes("login") ||
        op.path.toLowerCase().includes("token");

      return {
        operationId: op.operationId,
        method: op.method,
        path: op.path,
        isPublic: op.isReadOnly,
        isAuthRoute,
      };
    });
  }, [operations]);

  const [selectedOpIds, setSelectedOpIds] = useState<string[]>(() => {
    return discoveredTargets.map((t) => t.operationId);
  });

  const activeTargets = useMemo(() => {
    return discoveredTargets.filter((t) => selectedOpIds.includes(t.operationId));
  }, [discoveredTargets, selectedOpIds]);

  // Pre-execution planned checks
  const plannedChecks = useMemo(() => {
    return generatePlannedDisclosureChecks(activeTargets, selectedCategories);
  }, [activeTargets, selectedCategories]);

  const handleToggleCategory = (cat: SensitiveDataCategory) => {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
    );
  };

  const handleToggleOperation = (opId: string) => {
    setSelectedOpIds((prev) =>
      prev.includes(opId) ? prev.filter((id) => id !== opId) : [...prev, opId]
    );
  };

  const handleExecuteScan = async () => {
    if (!onRunDisclosureTests) {
      alert("Sensitive Data Disclosure runner not attached.");
      return;
    }

    if (activeTargets.length === 0) {
      alert("Please select at least one endpoint to inspect.");
      return;
    }

    if (selectedCategories.length === 0) {
      alert("Please select at least one sensitive data category.");
      return;
    }

    const request: DisclosureScanRequest = {
      baseUrl,
      targets: activeTargets,
      includeUnauthenticated,
      primaryIdentity: includePrimaryUser && primaryToken.trim()
        ? {
            id: "user-primary",
            name: "Primary Authenticated User",
            credential: { scheme: "bearer", token: primaryToken },
          }
        : undefined,
      enabledCategories: selectedCategories,
      timeoutMs: 5000,
      requestBudgetLimit: budgetLimit,
    };

    await onRunDisclosureTests(request);
  };

  const displayedFindings = useMemo(() => {
    if (!disclosureTestResponse?.findings) return [];
    if (filterOutcome === "ALL") return disclosureTestResponse.findings;
    return disclosureTestResponse.findings.filter((f) => f.outcome === filterOutcome);
  }, [disclosureTestResponse, filterOutcome]);

  return (
    <div className="space-y-6">
      {/* ── SAFETY & METHODOLOGY BANNER ───────────────────────────────────────── */}
      <div className="p-4 rounded-xl border border-indigo-500/30 bg-indigo-950/20 text-slate-200">
        <div className="flex items-start gap-3">
          <Key className="w-5 h-5 text-indigo-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <h4 className="text-sm font-semibold text-indigo-300">
                Phase 3E-A: Sensitive Data Exposure &amp; Information Disclosure Scanner
              </h4>
              <span className="px-2 py-0.5 rounded text-[10px] font-bold font-mono bg-indigo-900/60 text-indigo-200 border border-indigo-700/60">
                ACTIVE
              </span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              Recursively analyzes API response bodies and HTTP headers for leaked credentials, passwords, private keys,
              PII, and Luhn-verified financial PANs. Implements <strong>mandatory redaction-first masking</strong> so raw secrets
              are never stored in logs or findings. Distinguishes synthetic placeholders, public identifiers, and legitimate
              authentication responses from actual unauthorized disclosures.
            </p>
            <div className="flex flex-wrap items-center gap-4 pt-1 text-[11px] font-mono text-slate-400">
              <span>• Zero raw secrets stored</span>
              <span>• Luhn credit card validation</span>
              <span>• Synthetic placeholder exclusion</span>
              <span>• Legitimate auth token protection</span>
            </div>
          </div>
        </div>
      </div>

      {/* ── 1. ENDPOINTS & DISCOVERY ────────────────────────────────────────── */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FileText className="w-4 h-4 text-indigo-400" />
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
              1. Target Endpoint Inventory ({discoveredTargets.length} operations)
            </h3>
          </div>
          <span className="text-xs font-mono text-slate-400">
            {activeTargets.length} endpoints selected for inspection
          </span>
        </div>

        {discoveredTargets.length === 0 ? (
          <div className="text-center py-8 border border-dashed border-slate-800 rounded-xl space-y-2">
            <Info className="w-8 h-8 text-slate-600 mx-auto" />
            <p className="text-sm text-slate-400">No operations discovered in specification.</p>
            {onNavigateToDiscovery && (
              <button
                type="button"
                onClick={onNavigateToDiscovery}
                className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-blue-600 text-white"
              >
                Go to API Discovery
              </button>
            )}
          </div>
        ) : (
          <div className="max-h-52 overflow-y-auto space-y-1.5 pr-1">
            {discoveredTargets.map((target) => {
              const isSelected = selectedOpIds.includes(target.operationId);
              return (
                <div
                  key={target.operationId}
                  className={`p-2.5 rounded-lg border text-xs transition-all flex items-center justify-between ${
                    isSelected
                      ? "border-slate-700 bg-slate-950/70"
                      : "border-slate-800/60 bg-slate-950/30 opacity-60"
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={isSelected}
                      onChange={() => handleToggleOperation(target.operationId)}
                      className="rounded bg-slate-900 border-slate-700 text-indigo-600 focus:ring-0"
                    />
                    <MethodBadge method={target.method} />
                    <span className="font-mono text-slate-200 font-medium truncate">
                      {target.path}
                    </span>
                    {target.isAuthRoute && (
                      <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/60 px-1.5 py-0.2 rounded border border-emerald-800/60">
                        AUTH ROUTE
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* ── 2. DETECTION RULES & AUTH CONTEXTS ────────────────────────────────── */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-4">
        <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
          2. Sensitive Data Categories &amp; Inspection Contexts
        </h3>

        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2">
          {DISCLOSURE_CATEGORIES.map((cat) => {
            const isChecked = selectedCategories.includes(cat.id);
            return (
              <div
                key={cat.id}
                onClick={() => handleToggleCategory(cat.id)}
                className={`p-3 rounded-lg border cursor-pointer select-none transition-all ${
                  isChecked
                    ? "border-indigo-700/80 bg-indigo-950/20 text-slate-200"
                    : "border-slate-800 bg-slate-950/40 text-slate-400"
                }`}
              >
                <div className="flex items-center justify-between mb-1">
                  <span className="text-xs font-bold font-mono">{cat.label}</span>
                  {isChecked ? (
                    <CheckSquare className="w-4 h-4 text-indigo-400" />
                  ) : (
                    <Square className="w-4 h-4 text-slate-600" />
                  )}
                </div>
                <p className="text-[11px] text-slate-400 leading-snug">{cat.desc}</p>
              </div>
            );
          })}
        </div>

        {/* Multi-Identity Context Controls */}
        <div className="p-3.5 rounded-lg border border-slate-800 bg-slate-950/50 space-y-2 text-xs">
          <span className="font-bold text-slate-300 font-mono uppercase text-[11px] block">
            Inspection Contexts
          </span>
          <div className="flex flex-wrap gap-4 pt-1">
            <label className="flex items-center gap-2 cursor-pointer select-none text-slate-300">
              <input
                type="checkbox"
                checked={includeUnauthenticated}
                onChange={(e) => setIncludeUnauthenticated(e.target.checked)}
                className="rounded bg-slate-900 border-slate-700 text-indigo-600 focus:ring-0"
              />
              <span>Unauthenticated Access (Anonymous Caller)</span>
            </label>

            <label className="flex items-center gap-2 cursor-pointer select-none text-slate-300">
              <input
                type="checkbox"
                checked={includePrimaryUser}
                onChange={(e) => setIncludePrimaryUser(e.target.checked)}
                className="rounded bg-slate-900 border-slate-700 text-indigo-600 focus:ring-0"
              />
              <span>Authenticated Ordinary Caller</span>
            </label>
          </div>
        </div>

        {/* Execute Controls */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2 border-t border-slate-800">
          <div className="flex items-center gap-4 text-xs font-mono text-slate-400">
            <span>
              Request Cap:{" "}
              <input
                type="number"
                min={10}
                max={200}
                value={budgetLimit}
                onChange={(e) => setBudgetLimit(Number(e.target.value))}
                className="w-16 px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-200 text-center text-xs font-mono ml-1"
              />
            </span>
          </div>

          <button
            type="button"
            onClick={handleExecuteScan}
            disabled={disclosureTestingRunning || activeTargets.length === 0}
            className={`px-4 py-2 rounded-lg text-xs font-bold uppercase tracking-wider flex items-center gap-2 shadow-lg transition-all ${
              disclosureTestingRunning
                ? "bg-slate-800 text-slate-500 cursor-not-allowed"
                : "bg-indigo-600 hover:bg-indigo-500 text-white shadow-indigo-600/30 active:scale-95"
            }`}
          >
            {disclosureTestingRunning ? (
              <>
                <Clock className="w-4 h-4 animate-spin text-indigo-400" />
                Scanning for Sensitive Data...
              </>
            ) : (
              <>
                <Play className="w-4 h-4 fill-current" />
                Run Sensitive Data Scanner
              </>
            )}
          </button>
        </div>
      </div>

      {/* ── PLANNED DISCLOSURE CHECKS ────────────────────────────────────────── */}
      {plannedChecks.length > 0 && (
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-3">
          <div
            onClick={() => setShowPlannedChecks((prev) => !prev)}
            className="flex items-center justify-between cursor-pointer select-none"
          >
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-indigo-400" />
              <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
                Planned Sensitive Data Checks ({plannedChecks.length})
              </h3>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-indigo-950/80 text-indigo-300 border border-indigo-800/80">
                PRE-EXECUTION PLAN
              </span>
            </div>
            <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
              <span>{showPlannedChecks ? "Hide Plan" : "Show Plan"}</span>
              {showPlannedChecks ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
            </div>
          </div>

          {showPlannedChecks && (
            <div className="space-y-2 pt-2 border-t border-slate-800 max-h-80 overflow-y-auto pr-1">
              {plannedChecks.map((check) => (
                <div
                  key={check.id}
                  className="p-3 rounded-lg border border-slate-800/80 bg-slate-950/70 text-xs space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <CheckReadinessBadge readiness={check.readinessStatus} />
                      <MethodBadge method={check.targetOperation.method} />
                      <span className="font-mono text-slate-200 font-semibold truncate">
                        {check.targetOperation.path}
                      </span>
                    </div>
                    <span className="text-[11px] font-mono text-slate-400 font-semibold shrink-0">
                      {check.securityDomain}
                    </span>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono text-slate-300 pt-1 border-t border-slate-850">
                    <div>
                      <span className="text-slate-500 uppercase block text-[10px]">Generation Reason:</span>
                      <p className="text-slate-300">{check.generationReason}</p>
                    </div>
                    <div>
                      <span className="text-slate-500 uppercase block text-[10px]">Expected Security Behavior:</span>
                      <p className="text-emerald-400/90">{check.expectedSecurityBehavior}</p>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── 3. RESULTS & REDACTED FINDINGS ───────────────────────────────────── */}
      {disclosureTestResponse && (
        <div className="space-y-4">
          {/* Summary Metric Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-2 text-center">
            <div className="p-3 rounded-xl border border-slate-800 bg-slate-900/60">
              <span className="text-[10px] font-mono text-slate-500 uppercase block">Total Checks</span>
              <span className="text-lg font-bold font-mono text-slate-200">
                {disclosureTestResponse.summary.totalChecks}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-rose-900/60 bg-rose-950/30">
              <span className="text-[10px] font-mono text-rose-400 uppercase block">Confirmed Leaks</span>
              <span className="text-lg font-bold font-mono text-rose-400">
                {disclosureTestResponse.summary.confirmedUnauthorized}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-amber-900/60 bg-amber-950/30">
              <span className="text-[10px] font-mono text-amber-400 uppercase block">Indicators</span>
              <span className="text-lg font-bold font-mono text-amber-400">
                {disclosureTestResponse.summary.sensitiveIndicators}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-purple-900/60 bg-purple-950/30">
              <span className="text-[10px] font-mono text-purple-400 uppercase block">Info Disclosure</span>
              <span className="text-lg font-bold font-mono text-purple-400">
                {disclosureTestResponse.summary.infoDisclosures}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-cyan-900/60 bg-cyan-950/30">
              <span className="text-[10px] font-mono text-cyan-400 uppercase block">Needs Policy</span>
              <span className="text-lg font-bold font-mono text-cyan-400">
                {disclosureTestResponse.summary.needsPolicyCount}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-slate-800 bg-slate-900/60">
              <span className="text-[10px] font-mono text-slate-500 uppercase block">Duration</span>
              <span className="text-lg font-bold font-mono text-slate-300">
                {disclosureTestResponse.summary.durationMs}ms
              </span>
            </div>
          </div>

          {/* Filter Pills */}
          <div className="flex items-center gap-1.5 text-xs font-mono border-b border-slate-800 pb-2">
            <span className="text-slate-500 mr-2 flex items-center gap-1">
              <Filter className="w-3.5 h-3.5" /> Filter:
            </span>
            {(
              [
                "ALL",
                "CONFIRMED_UNAUTHORIZED_DISCLOSURE",
                "SENSITIVE_DATA_INDICATOR",
                "INFORMATION_DISCLOSURE",
                "NEEDS_POLICY",
              ] as const
            ).map((out) => (
              <button
                key={out}
                onClick={() => setFilterOutcome(out)}
                className={`px-2.5 py-1 rounded text-[11px] font-semibold transition-all ${
                  filterOutcome === out
                    ? "bg-indigo-600 text-white"
                    : "bg-slate-900 text-slate-400 hover:text-slate-200"
                }`}
              >
                {out.replace(/_/g, " ")}
              </button>
            ))}
          </div>

          {/* Finding Cards */}
          <div className="space-y-2">
            {displayedFindings.length === 0 ? (
              <div className="text-center py-8 border border-dashed border-slate-800 rounded-xl text-slate-400 text-xs">
                No sensitive data exposure findings match the selected filter.
              </div>
            ) : (
              displayedFindings.map((finding) => {
                const isExpanded = expandedFindingId === finding.id;
                const isConfirmed = finding.outcome === "CONFIRMED_UNAUTHORIZED_DISCLOSURE";

                return (
                  <div
                    key={finding.id}
                    className={`rounded-xl border transition-all ${
                      isConfirmed
                        ? "border-rose-700/80 bg-rose-950/20 shadow-md shadow-rose-950/40"
                        : "border-slate-800 bg-slate-900/60"
                    }`}
                  >
                    <div
                      onClick={() => setExpandedFindingId(isExpanded ? null : finding.id)}
                      className="p-3.5 flex items-center justify-between gap-3 cursor-pointer select-none"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <DisclosureOutcomeBadge outcome={finding.outcome} />
                        <SeverityBadge severity={finding.severity} />
                        <MethodBadge method={finding.method} />
                        <span className="font-mono text-xs text-slate-200 font-semibold truncate">
                          {finding.path}
                        </span>
                        <span className="text-xs text-indigo-400 font-mono hidden sm:inline-block">
                          [{finding.category}]
                        </span>
                      </div>

                      <div className="flex items-center gap-3 shrink-0 text-xs font-mono">
                        <span className="text-slate-400 hidden md:inline-block">
                          {finding.authContextUsed}
                        </span>
                        {isExpanded ? (
                          <ChevronUp className="w-4 h-4 text-slate-400" />
                        ) : (
                          <ChevronDown className="w-4 h-4 text-slate-400" />
                        )}
                      </div>
                    </div>

                    {isExpanded && (
                      <div className="p-4 border-t border-slate-800/80 space-y-3 text-xs bg-slate-950/40">
                        <div>
                          <h4 className="font-bold text-slate-200 text-sm">{finding.title}</h4>
                          <p className="text-slate-300 mt-1">{finding.description}</p>
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-[11px]">
                          <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
                            <span className="text-slate-500 uppercase block text-[10px]">
                              Affected Response Field(s):
                            </span>
                            <span className="text-amber-300 break-all">{finding.affectedFieldPath}</span>
                          </div>

                          <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
                            <span className="text-slate-500 uppercase block text-[10px]">
                              Redacted Evidence (Masked):
                            </span>
                            <span className="text-rose-300 break-all">{finding.redactedEvidence}</span>
                          </div>
                        </div>

                        <div className="p-3 rounded-lg bg-blue-950/20 border border-blue-800/40 text-blue-200">
                          <span className="font-bold uppercase text-[10px] block text-blue-300">
                            Remediation Guidance:
                          </span>
                          <p className="mt-0.5 text-[11px] leading-relaxed">{finding.remediation}</p>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}
