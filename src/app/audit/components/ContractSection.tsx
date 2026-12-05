"use client";

import React, { useState } from "react";
import {
  Play,
  Clock,
  Sparkles,
  CheckSquare,
  Square,
  AlertTriangle,
  AlertCircle,
  CheckCircle2,
  FileCode2,
  ShieldCheck,
  Filter,
  Check,
  ChevronDown,
  ChevronUp,
} from "lucide-react";
import type {
  OpenApiSpecSummary,
  DiscoveredOperation,
  ContractTestSuiteResponse,
  ContractTestResult,
} from "@/lib/contract/types";
import type {
  TestPlan,
  PlannedTest,
  TestReadinessState,
  ExecutionStatus,
} from "@/lib/domains/types";
import { MethodBadge, OriginBadge, ReadinessBadge, StatusBadge } from "./Badges";
import type { HttpMethod } from "@/lib/tester/types";

interface ContractSectionProps {
  specSummary: OpenApiSpecSummary | null;
  testPlan: TestPlan | null;
  planLoading: boolean;
  onGeneratePlan: () => Promise<void>;
  selectedOpIds: string[];
  onToggleOpSelection: (opId: string) => void;
  onSelectAllOps: () => void;
  onDeselectAllOps: () => void;
  onSelectReadOnlyOnly: () => void;
  contractFixtures: Record<
    string,
    {
      pathParams?: Record<string, string | number>;
      queryParams?: Record<string, string | number | boolean>;
      headers?: Record<string, string>;
      body?: unknown;
      confirmedDestructive?: boolean;
    }
  >;
  onContractFixturesChange: (fixtures: any) => void;
  authorizedToScan: boolean;
  onAuthorizedToScanChange: (auth: boolean) => void;
  allowDestructive: boolean;
  onAllowDestructiveChange: (allow: boolean) => void;
  contractRunning: boolean;
  contractResponse: ContractTestSuiteResponse | null;
  onRunContractTests: () => Promise<void>;
  selectedContractResult?: ContractTestResult | null;
  onSelectContractResult?: (res: ContractTestResult | null) => void;
  connectionError?: string | null;
  onNavigateToDiscovery?: () => void;
}

export function ContractSection({
  specSummary,
  testPlan,
  planLoading,
  onGeneratePlan,
  selectedOpIds,
  onToggleOpSelection,
  onSelectAllOps,
  onDeselectAllOps,
  onSelectReadOnlyOnly,
  contractFixtures,
  onContractFixturesChange,
  authorizedToScan,
  onAuthorizedToScanChange,
  allowDestructive,
  onAllowDestructiveChange,
  contractRunning,
  contractResponse,
  onRunContractTests,
  selectedContractResult: propSelectedResult,
  onSelectContractResult: propOnSelectResult,
  connectionError = null,
  onNavigateToDiscovery,
}: ContractSectionProps) {
  const [internalSelectedResult, setInternalSelectedResult] = useState<ContractTestResult | null>(null);
  const selectedContractResult = propSelectedResult !== undefined ? propSelectedResult : internalSelectedResult;
  const onSelectContractResult = propOnSelectResult || setInternalSelectedResult;

  // Domain category filter
  const [domainFilter, setDomainFilter] = useState<string>("ALL");
  const [methodFilter, setMethodFilter] = useState<string>("ALL");
  const [readinessFilter, setReadinessFilter] = useState<string>("ALL");
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const [showFixtureDrawer, setShowFixtureDrawer] = useState(false);
  const [editingOpId, setEditingOpId] = useState<string | null>(null);

  const operations = specSummary?.operations || [];

  // Filter operations based on domain, method, and status
  const filteredOperations = operations.filter((op) => {
    if (methodFilter !== "ALL" && op.method !== methodFilter) return false;

    // Filter by execution status
    if (statusFilter !== "ALL") {
      const res = contractResponse?.results.find((r) => r.operationId === op.operationId);
      if (statusFilter === "PASSED" && res?.status !== "PASS") return false;
      if (statusFilter === "FAILED" && res?.status !== "FAIL") return false;
      if (statusFilter === "ERROR" && res?.status !== "ERROR") return false;
      if (statusFilter === "UNTESTED" && res !== undefined) return false;
    }

    // Filter by domain
    if (domainFilter === "SCHEMA_RESPONSE" && op.method !== "GET") return false;
    if (domainFilter === "REQUEST_PAYLOAD" && !["POST", "PUT", "PATCH"].includes(op.method)) return false;
    if (domainFilter === "DESTRUCTIVE" && op.method !== "DELETE") return false;

    return true;
  });

  return (
    <div className="space-y-6">
      {/* Top Action Bar & Plan Generator */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900 p-4">
        <div>
          <h3 className="text-sm font-bold text-white flex items-center gap-2">
            OpenAPI Contract & Schema Conformance
            <OriginBadge origin="AUTO_GENERATED" />
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Validates real HTTP responses against schemas with exact error paths (e.g. response.body.books[0].price)
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={onGeneratePlan}
            disabled={planLoading || !specSummary}
            className="flex items-center gap-2 rounded-xl border border-purple-800 bg-purple-950/40 hover:bg-purple-900/50 px-4 py-2 text-xs font-semibold text-purple-200 transition"
          >
            {planLoading ? <Clock size={14} className="animate-spin" /> : <Sparkles size={14} />}
            Generate Test Plan
          </button>

          <button
            type="button"
            onClick={onRunContractTests}
            disabled={contractRunning || selectedOpIds.length === 0}
            className="flex items-center gap-2 rounded-xl bg-blue-600 px-5 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50 transition shadow-lg shadow-blue-500/20"
          >
            {contractRunning ? (
              <>
                <Clock size={14} className="animate-spin" />
                Validating Contracts...
              </>
            ) : (
              <>
                <Play size={14} />
                Run Contract Tests ({selectedOpIds.length})
              </>
            )}
          </button>
        </div>
      </div>

      {/* Connection Error Banner (Requirement 6) */}
      {connectionError && (
        <div className="rounded-xl border border-rose-900/70 bg-rose-950/30 p-4 text-xs text-rose-300 flex items-start gap-3">
          <AlertCircle size={18} className="text-rose-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="font-bold text-sm text-white">{connectionError}</p>
            <p className="text-slate-400 text-xs">
              Check that your target API server is running on the configured port. Test runs are halted automatically to prevent repetitive socket failures.
            </p>
          </div>
        </div>
      )}

      {/* Target Authorization & Destructive Safeguards (Requirements 5, 8) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div className="flex items-center gap-2.5 p-3 rounded-xl border border-slate-800 bg-slate-900/60 text-xs">
          <input
            type="checkbox"
            id="authGate"
            checked={authorizedToScan}
            onChange={(e) => onAuthorizedToScanChange(e.target.checked)}
            className="rounded border-slate-700 bg-slate-950 text-blue-600 focus:ring-0"
          />
          <label htmlFor="authGate" className="cursor-pointer text-slate-300">
            <span className="font-semibold text-white">Target Authorization:</span> I confirm that I own or have permission to test this target API.
          </label>
        </div>

        <div className="flex items-center gap-2.5 p-3 rounded-xl border border-slate-800 bg-slate-900/60 text-xs">
          <input
            type="checkbox"
            id="destructiveGate"
            checked={allowDestructive}
            onChange={(e) => onAllowDestructiveChange(e.target.checked)}
            className="rounded border-slate-700 bg-slate-950 text-rose-600 focus:ring-0"
          />
          <label htmlFor="destructiveGate" className="cursor-pointer text-slate-300">
            <span className="font-semibold text-white">Destructive Safeguard:</span> Explicitly allow destructive operations (DELETE / data wipe).
          </label>
        </div>
      </div>

      {/* Domain-Based Filter & Selection Bar (Requirements 3, 5) */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs border-b border-slate-800/80 pb-3">
          <div className="flex items-center gap-2">
            <span className="font-semibold text-slate-300 flex items-center gap-1.5">
              <Filter size={13} /> Domain Category:
            </span>
            <div className="flex items-center gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800">
              <button
                type="button"
                onClick={() => setDomainFilter("ALL")}
                className={`px-2 py-1 rounded text-xs transition ${
                  domainFilter === "ALL" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white"
                }`}
              >
                All Domains ({operations.length})
              </button>
              <button
                type="button"
                onClick={() => setDomainFilter("SCHEMA_RESPONSE")}
                className={`px-2 py-1 rounded text-xs transition ${
                  domainFilter === "SCHEMA_RESPONSE" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white"
                }`}
              >
                Response Schemas ({operations.filter((o) => o.method === "GET").length})
              </button>
              <button
                type="button"
                onClick={() => setDomainFilter("REQUEST_PAYLOAD")}
                className={`px-2 py-1 rounded text-xs transition ${
                  domainFilter === "REQUEST_PAYLOAD" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white"
                }`}
              >
                Request Validation ({operations.filter((o) => ["POST", "PUT", "PATCH"].includes(o.method)).length})
              </button>
              <button
                type="button"
                onClick={() => setDomainFilter("DESTRUCTIVE")}
                className={`px-2 py-1 rounded text-xs transition ${
                  domainFilter === "DESTRUCTIVE" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white"
                }`}
              >
                Destructive Operations ({operations.filter((o) => o.method === "DELETE").length})
              </button>
            </div>
          </div>

          {/* Selection Controls (Requirement 5: default to safe read-only tests) */}
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onSelectReadOnlyOnly}
              className="px-2.5 py-1 rounded-lg border border-emerald-900/60 bg-emerald-950/30 text-emerald-300 hover:bg-emerald-900/40 text-[11px] font-medium transition"
            >
              Select Safe Read-Only (GET)
            </button>
            <button
              type="button"
              onClick={onSelectAllOps}
              className="px-2 py-1 text-slate-400 hover:text-white text-[11px]"
            >
              Select All
            </button>
            <button
              type="button"
              onClick={onDeselectAllOps}
              className="px-2 py-1 text-slate-400 hover:text-white text-[11px]"
            >
              Deselect All
            </button>
          </div>
        </div>

        {/* Status Filter Pills */}
        {contractResponse && (
          <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-400">Filter Results:</span>
            {["ALL", "PASSED", "FAILED", "ERROR"].map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setStatusFilter(s)}
                className={`px-2.5 py-0.5 rounded-full text-[11px] font-mono transition ${
                  statusFilter === s ? "bg-slate-700 text-white font-bold" : "text-slate-500 hover:text-slate-300"
                }`}
              >
                {s}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Contract Results Summary Bar */}
      {contractResponse && (
        <div className="grid grid-cols-2 sm:grid-cols-6 gap-3 rounded-2xl border border-slate-800 bg-slate-900 p-4 text-center">
          <div>
            <p className="text-xs text-slate-400">Total Tested</p>
            <p className="text-xl font-bold text-white">{contractResponse.summary.total}</p>
          </div>
          <div>
            <p className="text-xs text-emerald-400">Conforming (PASS)</p>
            <p className="text-xl font-bold text-emerald-400">{contractResponse.summary.passed}</p>
          </div>
          <div>
            <p className="text-xs text-amber-400">Schema Violations</p>
            <p className="text-xl font-bold text-amber-400">{contractResponse.summary.failed}</p>
          </div>
          <div>
            <p className="text-xs text-rose-400">Transport Errors</p>
            <p className="text-xl font-bold text-rose-400">{contractResponse.summary.errors}</p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Skipped</p>
            <p className="text-xl font-bold text-slate-400">{contractResponse.summary.skipped}</p>
          </div>
          <div>
            <p className="text-xs text-blue-400">Execution Duration</p>
            <p className="text-xl font-bold text-blue-300">{contractResponse.summary.durationMs}ms</p>
          </div>
        </div>
      )}

      {/* Operations List & Schema Inspector Split View */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Operations List */}
        <div className="lg:col-span-5 space-y-2">
          <div className="flex items-center justify-between px-1">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Operations to Verify ({filteredOperations.length})
            </h3>
            <span className="text-[11px] text-slate-500">
              {selectedOpIds.length} of {operations.length} selected
            </span>
          </div>

          <div className="space-y-2 max-h-[580px] overflow-y-auto pr-1">
            {filteredOperations.map((op) => {
              const isSelected = selectedOpIds.includes(op.operationId);
              const result = contractResponse?.results.find((r) => r.operationId === op.operationId);
              const isInspecting = selectedContractResult?.operationId === op.operationId;

              return (
                <div
                  key={op.operationId}
                  onClick={() => result && onSelectContractResult(result)}
                  className={`cursor-pointer rounded-xl border p-3.5 transition flex items-center justify-between gap-3 ${
                    isInspecting
                      ? "border-blue-500 bg-blue-950/20"
                      : "border-slate-800 bg-slate-900 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onToggleOpSelection(op.operationId);
                      }}
                      className="text-slate-400 hover:text-white"
                    >
                      {isSelected ? (
                        <CheckSquare size={16} className="text-blue-400" />
                      ) : (
                        <Square size={16} />
                      )}
                    </button>

                    <MethodBadge method={op.method} />

                    <div className="min-w-0">
                      <p className="text-xs font-semibold text-white truncate">{op.summary}</p>
                      <p className="text-[11px] text-slate-400 font-mono truncate">{op.path}</p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {result ? (
                      <StatusBadge status={result.status as ExecutionStatus} />
                    ) : (
                      <span className="text-[10px] font-mono text-slate-500">
                        {op.isReadOnly ? "Read-Only" : "State-Change"}
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Deep Mismatch & Schema Conformance Inspector */}
        <div className="lg:col-span-7">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 px-1 mb-2">
            Schema Conformance & Exact Mismatch Inspector
          </h3>

          {selectedContractResult ? (
            <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5 space-y-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800">
                <div>
                  <div className="flex items-center gap-2">
                    <MethodBadge method={selectedContractResult.method} />
                    <span className="font-bold text-white text-sm">{selectedContractResult.path}</span>
                  </div>
                  <p className="text-[11px] font-mono text-slate-400 mt-0.5 break-all">
                    {selectedContractResult.url}
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  <StatusBadge status={selectedContractResult.status as ExecutionStatus} />
                  <span className="text-xs font-mono text-slate-400">
                    {selectedContractResult.httpStatus ? `HTTP ${selectedContractResult.httpStatus}` : "No Response"}
                  </span>
                  <span className="text-xs font-mono text-slate-500">
                    {selectedContractResult.durationMs}ms
                  </span>
                </div>
              </div>

              {/* Exact Mismatch Location Cards */}
              {selectedContractResult.mismatches && selectedContractResult.mismatches.length > 0 && (
                <div className="space-y-3">
                  <h4 className="font-bold uppercase tracking-wider text-amber-400 flex items-center gap-1.5 text-xs">
                    <AlertTriangle size={14} />
                    Contract Violations Detected ({selectedContractResult.mismatches.length})
                  </h4>
                  <div className="space-y-2">
                    {selectedContractResult.mismatches.map((m, idx) => (
                      <div
                        key={idx}
                        className="rounded-xl border border-amber-900/60 bg-amber-950/20 p-3.5 space-y-1.5 text-xs"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono font-bold text-amber-300">{m.location}</span>
                          <span className="text-[10px] uppercase font-bold text-amber-400 bg-amber-950/60 px-2 py-0.5 rounded border border-amber-800">
                            Schema Mismatch
                          </span>
                        </div>
                        <p className="text-slate-200">{m.message}</p>
                        <div className="grid grid-cols-2 gap-2 pt-1 font-mono text-[11px]">
                          <div className="bg-slate-950/90 p-2 rounded-lg border border-slate-800">
                            <span className="text-slate-400 block text-[10px]">Expected by OpenAPI Contract:</span>
                            <span className="text-emerald-300">{JSON.stringify(m.expected)}</span>
                          </div>
                          <div className="bg-slate-950/90 p-2 rounded-lg border border-slate-800">
                            <span className="text-slate-400 block text-[10px]">Actual Received from Server:</span>
                            <span className="text-rose-300">{JSON.stringify(m.actual)}</span>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Passed Status */}
              {selectedContractResult.status === "PASS" && (
                <div className="rounded-xl border border-emerald-900/50 bg-emerald-950/20 p-4 text-xs text-emerald-300 flex items-center gap-2">
                  <CheckCircle2 size={18} className="text-emerald-400 shrink-0" />
                  <span>
                    Full Schema Conformance: The actual API response payload, HTTP status code ({selectedContractResult.httpStatus}), and headers strictly adhere to the OpenAPI contract definition.
                  </span>
                </div>
              )}

              {/* Transport Error */}
              {selectedContractResult.error && (
                <div className="rounded-xl border border-rose-900/60 bg-rose-950/20 p-4 text-xs text-rose-300 space-y-1">
                  <p className="font-bold flex items-center gap-1.5">
                    <AlertCircle size={14} /> Transport / Connection Error
                  </p>
                  <p className="font-mono text-slate-300">{selectedContractResult.error}</p>
                </div>
              )}

              {/* Response Preview */}
              {selectedContractResult.responsePreview && (
                <div className="space-y-1.5 pt-2 border-t border-slate-800">
                  <h4 className="font-semibold text-slate-400 uppercase tracking-wider text-[10px]">
                    Captured Response Payload
                  </h4>
                  <pre className="p-3 rounded-xl border border-slate-800 bg-slate-950 font-mono text-slate-300 overflow-x-auto max-h-48 text-xs">
                    {selectedContractResult.responsePreview.bodySnippet}
                  </pre>
                </div>
              )}
            </div>
          ) : (
            <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-12 text-center text-slate-500">
              <FileCode2 size={36} className="mx-auto mb-2 opacity-40" />
              <p className="text-xs font-medium">Select an executed contract test to inspect exact JSON schema mismatches</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
