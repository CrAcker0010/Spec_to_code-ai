"use client";

import React, { useState, useMemo } from "react";
import {
  Terminal,
  Bug,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Play,
  CheckSquare,
  Square,
  ChevronDown,
  ChevronUp,
  Filter,
  Sparkles,
  Info,
  CheckCircle2,
  Clock,
  Layers,
} from "lucide-react";
import type { OpenApiSpecSummary } from "@/lib/contract/types";
import type {
  InputSecuritySuiteRequest,
  InputSecuritySuiteResponse,
  InputCheckCategory,
  InputSecurityFinding,
  InputSecurityOutcome,
} from "@/lib/security/input-types";
import {
  discoverInputsForOperation,
  estimateRequestBudget,
  generatePlannedSecurityChecks,
} from "@/lib/security/input-discovery";
import {
  MethodBadge,
  OriginBadge,
  InputOutcomeBadge,
  InputClassificationBadge,
  SeverityBadge,
  CheckReadinessBadge,
} from "./Badges";

interface InputScannerSubTabProps {
  baseUrl: string;
  specSummary: OpenApiSpecSummary | null;
  inputTestResponse?: InputSecuritySuiteResponse | null;
  onRunInputTests?: (request: InputSecuritySuiteRequest) => Promise<void>;
  inputTestingRunning?: boolean;
  onNavigateToDiscovery?: () => void;
}

const ALL_CATEGORIES: { id: InputCheckCategory; label: string; desc: string; group: string }[] = [
  // ── Phase 3D-A: Core Injection ──────────────────────────────────────────────
  {
    id: "SQLI_INDICATOR",
    label: "SQL Injection Indicators",
    desc: "Syntax anomaly probes and multi-family database error disclosure detection",
    group: "Injection (Phase 3D-A)",
  },
  {
    id: "NOSQLI_INDICATOR",
    label: "NoSQL Operator Interpretation",
    desc: "Structured object ($ne, $gt) and operator injection in scalar fields",
    group: "Injection (Phase 3D-A)",
  },
  {
    id: "TYPE_CONFUSION",
    label: "Type Confusion Probing",
    desc: "Supplies unexpected primitive types to test server-side coercion and crashes",
    group: "Injection (Phase 3D-A)",
  },
  {
    id: "SCHEMA_VALIDATION_BYPASS",
    label: "Schema Validation Bypass",
    desc: "Tests prototype pollution attributes and unexpected additional properties",
    group: "Injection (Phase 3D-A)",
  },
  {
    id: "BOUNDARY_VALIDATION",
    label: "Boundary & Null Validation",
    desc: "Integer overflow, negative boundaries, null bytes, and empty string limits",
    group: "Injection (Phase 3D-A)",
  },
  {
    id: "ERROR_DISCLOSURE",
    label: "Error & Stack Trace Disclosure",
    desc: "Detects unhandled internal stack traces, file paths, and runtime leaks",
    group: "Injection (Phase 3D-A)",
  },
  // ── Phase 3D-B: Advanced Input Security ────────────────────────────────────
  {
    id: "COMMAND_INJECTION_INDICATOR",
    label: "Command Injection Indicators",
    desc: "Inert shell metacharacters (;, |, &, `) to detect subprocess error indicators",
    group: "Advanced Input (Phase 3D-B)",
  },
  {
    id: "TEMPLATE_INJECTION_INDICATOR",
    label: "Template Expression Evaluation",
    desc: "Harmless math expressions (${7*7}, {{7*7}}) to detect server-side template engines",
    group: "Advanced Input (Phase 3D-B)",
  },
  {
    id: "PATH_TRAVERSAL_INDICATOR",
    label: "Path Traversal Indicators",
    desc: "Safe disposable fixture path probes to detect directory traversal weaknesses",
    group: "Advanced Input (Phase 3D-B)",
  },
  {
    id: "HEADER_INJECTION_INDICATOR",
    label: "Header Injection (CRLF)",
    desc: "CRLF sequences to detect unescaped HTTP response header injection",
    group: "Advanced Input (Phase 3D-B)",
  },
  {
    id: "PARSER_CONFUSION",
    label: "JSON Parser Confusion",
    desc: "Deep nesting and type inversion to test parser stack depth limits",
    group: "Advanced Input (Phase 3D-B)",
  },
];

export function InputScannerSubTab({
  baseUrl,
  specSummary,
  inputTestResponse,
  onRunInputTests,
  inputTestingRunning = false,
  onNavigateToDiscovery,
}: InputScannerSubTabProps) {
  // Check categories selected
  const [selectedCategories, setSelectedCategories] = useState<InputCheckCategory[]>([
    "SQLI_INDICATOR",
    "NOSQLI_INDICATOR",
    "TYPE_CONFUSION",
    "SCHEMA_VALIDATION_BYPASS",
    "BOUNDARY_VALIDATION",
    "ERROR_DISCLOSURE",
    "COMMAND_INJECTION_INDICATOR",
    "TEMPLATE_INJECTION_INDICATOR",
    "PATH_TRAVERSAL_INDICATOR",
    "HEADER_INJECTION_INDICATOR",
    "PARSER_CONFUSION",
  ]);

  // Safety confirmation for mutation methods
  const [confirmedMutationApproved, setConfirmedMutationApproved] = useState(false);
  const [budgetLimit, setBudgetLimit] = useState(100);
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>(null);
  const [filterOutcome, setFilterOutcome] = useState<"ALL" | InputSecurityOutcome>("ALL");
  const [showPlannedChecks, setShowPlannedChecks] = useState(false);

  // Dynamically discover inputs from spec operations
  const discoveredTargets = useMemo(() => {
    if (!specSummary?.operations) return [];
    return specSummary.operations.map((op) => discoverInputsForOperation(op));
  }, [specSummary]);

  // Selected operation IDs for scanning
  const [selectedOpIds, setSelectedOpIds] = useState<string[]>(() => {
    return discoveredTargets.map((t) => t.operationId);
  });

  const activeTargets = useMemo(() => {
    return discoveredTargets.filter((t) => selectedOpIds.includes(t.operationId));
  }, [discoveredTargets, selectedOpIds]);

  const allDiscoveredInputsCount = useMemo(() => {
    return discoveredTargets.reduce((acc, t) => acc + t.inputs.length, 0);
  }, [discoveredTargets]);

  // Dynamically planned security checks model (Phase 3D-B Section 4)
  const plannedChecks = useMemo(() => {
    return generatePlannedSecurityChecks(activeTargets, selectedCategories);
  }, [activeTargets, selectedCategories]);

  // Budget estimation
  const budgetEstimate = useMemo(() => {
    return estimateRequestBudget(activeTargets, selectedCategories);
  }, [activeTargets, selectedCategories]);

  const handleToggleCategory = (cat: InputCheckCategory) => {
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
    if (!onRunInputTests) {
      alert("Input testing runner not attached.");
      return;
    }

    if (activeTargets.length === 0) {
      alert("Please select at least one endpoint to test.");
      return;
    }

    if (selectedCategories.length === 0) {
      alert("Please select at least one check category.");
      return;
    }

    const request: InputSecuritySuiteRequest = {
      baseUrl,
      targets: activeTargets,
      enabledCategories: selectedCategories,
      confirmedMutationApproved,
      timeoutMs: 5000,
      requestBudgetLimit: budgetLimit,
    };

    await onRunInputTests(request);
  };

  // Filter findings
  const displayedFindings = useMemo(() => {
    if (!inputTestResponse?.findings) return [];
    if (filterOutcome === "ALL") return inputTestResponse.findings;
    return inputTestResponse.findings.filter((f) => f.outcome === filterOutcome);
  }, [inputTestResponse, filterOutcome]);

  return (
    <div className="space-y-6">
      {/* ── SAFETY & METHODOLOGY BANNER ───────────────────────────────────────── */}
      <div className="p-4 rounded-xl border border-rose-500/30 bg-rose-950/20 text-slate-200">
        <div className="flex items-start gap-3">
          <Terminal className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <h4 className="text-sm font-semibold text-rose-300">
                Phase 3D-A/3D-B: Injection &amp; Advanced Input Security Engine
              </h4>
              <span className="px-2 py-0.5 rounded text-[10px] font-bold font-mono bg-rose-900/60 text-rose-200 border border-rose-700/60">
                ACTIVE
              </span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              Executes controlled, non-destructive input security checks across discovered parameters and request bodies.
              Employs <strong>baseline-first testing</strong>, multi-family database error detection, NoSQL operator probing,
              command injection indicators, template expression evaluation, path traversal confinement, CRLF header injection,
              and JSON parser confusion probing. Never infers a vulnerability solely from an HTTP 500 response.
            </p>
            <div className="flex flex-wrap items-center gap-4 pt-1 text-[11px] font-mono text-slate-400">
              <span>• Safe inert metacharacters only (no shell execution)</span>
              <span>• No system file access</span>
              <span>• Mutation Safety Gate Enforced</span>
              <span>• Credential redaction enforced</span>
            </div>
          </div>
        </div>
      </div>

      {/* ── 1. CONFIGURATION & DISCOVERED INPUTS ─────────────────────────────── */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Bug className="w-4 h-4 text-rose-400" />
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
              1. Discovered Inputs & Endpoint Inventory
            </h3>
          </div>
          <span className="text-xs font-mono text-slate-400">
            {allDiscoveredInputsCount} inputs across {discoveredTargets.length} endpoints
          </span>
        </div>

        {discoveredTargets.length === 0 ? (
          <div className="text-center py-8 border border-dashed border-slate-800 rounded-xl space-y-2">
            <Info className="w-8 h-8 text-slate-600 mx-auto" />
            <p className="text-sm text-slate-400">No endpoints or inputs discovered yet.</p>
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
          <div className="space-y-3">
            <div className="max-h-60 overflow-y-auto space-y-2 pr-1">
              {discoveredTargets.map((target) => {
                const isSelected = selectedOpIds.includes(target.operationId);
                const hasMutation = target.method !== "GET";

                return (
                  <div
                    key={target.operationId}
                    className={`p-3 rounded-lg border text-xs transition-all ${
                      isSelected
                        ? "border-slate-700 bg-slate-950/70"
                        : "border-slate-800/60 bg-slate-950/30 opacity-60"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={() => handleToggleOperation(target.operationId)}
                          className="rounded bg-slate-900 border-slate-700 text-rose-600 focus:ring-0"
                        />
                        <MethodBadge method={target.method} />
                        <span className="font-mono text-slate-200 font-medium truncate">
                          {target.path}
                        </span>
                        {hasMutation && (
                          <span className="text-[10px] font-mono text-amber-400 bg-amber-950/60 px-1.5 py-0.2 rounded border border-amber-800/60">
                            MUTATION
                          </span>
                        )}
                      </div>
                      <span className="text-[11px] font-mono text-slate-400 shrink-0">
                        {target.inputs.length} inputs
                      </span>
                    </div>

                    {/* Discovered Inputs Pills */}
                    {isSelected && target.inputs.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 mt-2 pt-2 border-t border-slate-800/60">
                        {target.inputs.map((input) => (
                          <span
                            key={input.id}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono bg-slate-900 text-slate-300 border border-slate-800"
                            title={`Type: ${input.schemaType}, Location: ${input.location}`}
                          >
                            <span className="text-slate-500 text-[10px] uppercase">
                              [{input.location}]
                            </span>
                            <span className="font-semibold text-rose-300">{input.name}</span>
                            <span className="text-slate-500">({input.schemaType})</span>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* ── 2. CHECK CATEGORIES & SAFETY GATES ──────────────────────────────── */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-4">
        <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
          2. Check Categories & Safety Controls
        </h3>

        {/* Phase 3D-A Group */}
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <span className="text-[11px] font-bold uppercase tracking-widest text-slate-500 font-mono">Phase 3D-A — Core Injection</span>
            <div className="flex-1 h-px bg-slate-800" />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2">
            {ALL_CATEGORIES.filter((c) => c.group.includes("3D-A")).map((cat) => {
              const isChecked = selectedCategories.includes(cat.id);
              return (
                <div
                  key={cat.id}
                  onClick={() => handleToggleCategory(cat.id)}
                  className={`p-3 rounded-lg border cursor-pointer select-none transition-all ${
                    isChecked
                      ? "border-rose-700/80 bg-rose-950/20 text-slate-200"
                      : "border-slate-800 bg-slate-950/40 text-slate-400"
                  }`}
                >
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-bold font-mono">{cat.label}</span>
                    {isChecked ? (
                      <CheckSquare className="w-4 h-4 text-rose-400" />
                    ) : (
                      <Square className="w-4 h-4 text-slate-600" />
                    )}
                  </div>
                  <p className="text-[11px] text-slate-400 leading-snug">{cat.desc}</p>
                </div>
              );
            })}
          </div>
        </div>

        {/* Phase 3D-B Group */}
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <span className="text-[11px] font-bold uppercase tracking-widest text-slate-500 font-mono">Phase 3D-B — Advanced Input Security</span>
            <div className="flex-1 h-px bg-slate-800" />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2">
            {ALL_CATEGORIES.filter((c) => c.group.includes("3D-B")).map((cat) => {
              const isChecked = selectedCategories.includes(cat.id);
              return (
                <div
                  key={cat.id}
                  onClick={() => handleToggleCategory(cat.id)}
                  className={`p-3 rounded-lg border cursor-pointer select-none transition-all ${
                    isChecked
                      ? "border-violet-700/80 bg-violet-950/20 text-slate-200"
                      : "border-slate-800 bg-slate-950/40 text-slate-400"
                  }`}
                >
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-bold font-mono">{cat.label}</span>
                    {isChecked ? (
                      <CheckSquare className="w-4 h-4 text-violet-400" />
                    ) : (
                      <Square className="w-4 h-4 text-slate-600" />
                    )}
                  </div>
                  <p className="text-[11px] text-slate-400 leading-snug">{cat.desc}</p>
                </div>
              );
            })}
          </div>
        </div>

        {/* Safety Gate Confirmation */}
        <div className="p-3.5 rounded-lg border border-amber-800/50 bg-amber-950/20 space-y-2">
          <label className="flex items-start gap-2.5 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={confirmedMutationApproved}
              onChange={(e) => setConfirmedMutationApproved(e.target.checked)}
              className="rounded bg-slate-900 border-amber-700 text-amber-500 focus:ring-0 mt-0.5"
            />
            <div className="space-y-0.5">
              <span className="text-xs font-semibold text-amber-300">
                Confirm Operator Permission for Mutation Methods (POST / PUT / PATCH / DELETE)
              </span>
              <p className="text-[11px] text-slate-300">
                Mutations alter backend application state. When unchecked, testing safely runs only read-only
                endpoints (GET / HEAD) and skips mutations with an INCONCLUSIVE notice.
              </p>
            </div>
          </label>
        </div>

        {/* Request Budget Preview & Execute Controls */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2 border-t border-slate-800">
          <div className="flex items-center gap-4 text-xs font-mono text-slate-400">
            <span>
              Estimated Budget:{" "}
              <strong className="text-rose-400">{budgetEstimate.totalEstimatedRequests}</strong> HTTP requests
            </span>
            <span>
              Max Budget Cap:{" "}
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
            disabled={inputTestingRunning || activeTargets.length === 0}
            className={`px-4 py-2 rounded-lg text-xs font-bold uppercase tracking-wider flex items-center gap-2 shadow-lg transition-all ${
              inputTestingRunning
                ? "bg-slate-800 text-slate-500 cursor-not-allowed"
                : "bg-rose-600 hover:bg-rose-500 text-white shadow-rose-600/30 active:scale-95"
            }`}
          >
            {inputTestingRunning ? (
              <>
                <Clock className="w-4 h-4 animate-spin text-rose-400" />
                Executing Injection Suite...
              </>
            ) : (
              <>
                <Play className="w-4 h-4 fill-current" />
                Run Injection & Input Suite
              </>
            )}
          </button>
        </div>
      </div>

      {/* ── PLANNED SECURITY CHECKS (Phase 3D-B Section 4) ──────────────────── */}
      {plannedChecks.length > 0 && (
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-3">
          <div
            onClick={() => setShowPlannedChecks((prev) => !prev)}
            className="flex items-center justify-between cursor-pointer select-none"
          >
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-violet-400" />
              <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
                Planned Security Checks ({plannedChecks.length})
              </h3>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-violet-950/80 text-violet-300 border border-violet-800/80">
                PRE-EXECUTION PLAN
              </span>
            </div>
            <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
              <span>{showPlannedChecks ? "Hide Plan" : "Show Plan"}</span>
              {showPlannedChecks ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
            </div>
          </div>

          {showPlannedChecks && (
            <div className="space-y-2 pt-2 border-t border-slate-800 max-h-96 overflow-y-auto pr-1">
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
                      <span className="text-[11px] font-mono text-violet-300">
                        [{check.inputLocation}:{check.inputName}]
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

                  {check.requiredFixtures.length > 0 && (
                    <div className="flex items-center gap-2 text-[10px] font-mono text-slate-400">
                      <span className="text-slate-500 uppercase">Required Fixtures:</span>
                      {check.requiredFixtures.map((fix) => (
                        <span key={fix} className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-amber-300">
                          {fix}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── 3. LIVE RESULTS & COMPARATIVE TRACES ─────────────────────────────── */}
      {inputTestResponse && (
        <div className="space-y-4">
          {/* Summary Metric Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-7 gap-2 text-center">
            <div className="p-3 rounded-xl border border-slate-800 bg-slate-900/60">
              <span className="text-[10px] font-mono text-slate-500 uppercase block">Total Checks</span>
              <span className="text-lg font-bold font-mono text-slate-200">
                {inputTestResponse.summary.totalChecks}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-rose-900/60 bg-rose-950/30">
              <span className="text-[10px] font-mono text-rose-400 uppercase block">Confirmed</span>
              <span className="text-lg font-bold font-mono text-rose-400">
                {inputTestResponse.summary.confirmed}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-amber-900/60 bg-amber-950/30">
              <span className="text-[10px] font-mono text-amber-400 uppercase block">Potential</span>
              <span className="text-lg font-bold font-mono text-amber-400">
                {inputTestResponse.summary.potential}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-emerald-900/60 bg-emerald-950/30">
              <span className="text-[10px] font-mono text-emerald-400 uppercase block">Validated</span>
              <span className="text-lg font-bold font-mono text-emerald-400">
                {inputTestResponse.summary.notConfirmed}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-blue-900/60 bg-blue-950/30">
              <span className="text-[10px] font-mono text-blue-400 uppercase block">Needs Fixture</span>
              <span className="text-lg font-bold font-mono text-blue-400">
                {inputTestResponse.summary.needsFixture ?? 0}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-slate-800 bg-slate-900/60">
              <span className="text-[10px] font-mono text-slate-400 uppercase block">Inconclusive</span>
              <span className="text-lg font-bold font-mono text-slate-400">
                {inputTestResponse.summary.inconclusive}
              </span>
            </div>

            <div className="p-3 rounded-xl border border-slate-800 bg-slate-900/60">
              <span className="text-[10px] font-mono text-slate-500 uppercase block">Duration</span>
              <span className="text-lg font-bold font-mono text-slate-300">
                {inputTestResponse.summary.durationMs}ms
              </span>
            </div>
          </div>

          {/* Filter Pills */}
          <div className="flex items-center gap-1.5 text-xs font-mono border-b border-slate-800 pb-2">
            <span className="text-slate-500 mr-2 flex items-center gap-1">
              <Filter className="w-3.5 h-3.5" /> Filter:
            </span>
            {(["ALL", "CONFIRMED", "POTENTIAL", "NOT_CONFIRMED", "NEEDS_FIXTURE", "INCONCLUSIVE"] as const).map((out) => (
              <button
                key={out}
                onClick={() => setFilterOutcome(out)}
                className={`px-2.5 py-1 rounded text-[11px] font-semibold transition-all ${
                  filterOutcome === out
                    ? "bg-rose-600 text-white"
                    : "bg-slate-900 text-slate-400 hover:text-slate-200"
                }`}
              >
                {out}
              </button>
            ))}
          </div>

          {/* Finding Cards */}
          <div className="space-y-2">
            {displayedFindings.length === 0 ? (
              <div className="text-center py-8 border border-dashed border-slate-800 rounded-xl text-slate-400 text-xs">
                No findings match the selected filter.
              </div>
            ) : (
              displayedFindings.map((finding) => {
                const isExpanded = expandedFindingId === finding.id;
                const isConfirmed = finding.outcome === "CONFIRMED";

                return (
                  <div
                    key={finding.id}
                    className={`rounded-xl border transition-all ${
                      isConfirmed
                        ? "border-rose-700/80 bg-rose-950/20 shadow-md shadow-rose-950/40"
                        : finding.outcome === "POTENTIAL"
                        ? "border-amber-700/60 bg-amber-950/20"
                        : "border-slate-800 bg-slate-900/60"
                    }`}
                  >
                    <div
                      onClick={() => setExpandedFindingId(isExpanded ? null : finding.id)}
                      className="p-3.5 flex items-center justify-between gap-3 cursor-pointer select-none"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <InputOutcomeBadge outcome={finding.outcome} />
                        <InputClassificationBadge classification={finding.classification} />
                        <SeverityBadge severity={finding.severity} />
                        <MethodBadge method={finding.method} />
                        <span className="font-mono text-xs text-slate-200 font-semibold truncate">
                          {finding.path}
                        </span>
                        <span className="text-xs text-rose-400 font-mono hidden sm:inline-block">
                          [{finding.inputName}]
                        </span>
                      </div>

                      <div className="flex items-center gap-3 shrink-0 text-xs font-mono">
                        <span className="text-slate-400 hidden md:inline-block">
                          {finding.checkCategory}
                        </span>
                        {isExpanded ? (
                          <ChevronUp className="w-4 h-4 text-slate-400" />
                        ) : (
                          <ChevronDown className="w-4 h-4 text-slate-400" />
                        )}
                      </div>
                    </div>

                    {isExpanded && (
                      <div className="px-4 pb-4 pt-2 border-t border-slate-800/80 bg-slate-950/60 text-xs space-y-3">
                        {/* Comparative Traces */}
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-[11px]">
                          <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                            <span className="text-slate-500 block">Baseline Request:</span>
                            <span className="font-bold text-emerald-400">
                              HTTP {finding.baselineTrace.httpStatus ?? "None"} ({finding.baselineTrace.durationMs}ms)
                            </span>
                            <span className="text-slate-400 text-[10px] block truncate mt-1">
                              {finding.baselineTrace.url}
                            </span>
                          </div>

                          <div
                            className={`p-2.5 rounded-lg border ${
                              isConfirmed
                                ? "bg-rose-950/40 border-rose-800"
                                : "bg-slate-900 border-slate-800"
                            }`}
                          >
                            <span className="text-slate-500 block">Mutated Probe Request:</span>
                            <span
                              className={`font-bold ${
                                isConfirmed ? "text-rose-400" : "text-emerald-400"
                              }`}
                            >
                              HTTP {finding.mutatedTrace.httpStatus ?? "None"} ({finding.mutatedTrace.durationMs}ms)
                            </span>
                            <span className="text-slate-400 text-[10px] block truncate mt-1">
                              {finding.mutatedTrace.description}
                            </span>
                          </div>
                        </div>

                        {/* Title & Description */}
                        <div>
                          <div className="text-xs font-bold text-slate-200 mb-1">{finding.title}</div>
                          <p className="text-slate-300 leading-relaxed">{finding.description}</p>
                        </div>

                        {/* Concrete Evidence */}
                        <div className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800 text-slate-300">
                          <span className="text-[10px] font-bold font-mono text-slate-500 uppercase block mb-0.5">
                            Concrete Evidence
                          </span>
                          <p className="font-mono text-[11px] text-rose-300/90">{finding.evidence}</p>
                        </div>

                        {/* Reproduction Steps */}
                        {finding.reproductionSteps && finding.reproductionSteps.length > 0 && (
                          <div>
                            <span className="text-[10px] font-bold font-mono text-slate-500 uppercase block mb-1">
                              Reproduction Steps
                            </span>
                            <ol className="list-decimal list-inside space-y-0.5 font-mono text-[11px] text-slate-400">
                              {finding.reproductionSteps.map((step, idx) => (
                                <li key={idx}>{step}</li>
                              ))}
                            </ol>
                          </div>
                        )}

                        {/* Remediation */}
                        <div className="p-2.5 rounded-lg bg-blue-950/30 border border-blue-800/60 text-blue-200">
                          <span className="text-[10px] font-bold font-mono text-blue-400 uppercase block mb-0.5">
                            Recommended Remediation
                          </span>
                          <p className="text-[11px] leading-relaxed">{finding.remediation}</p>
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
