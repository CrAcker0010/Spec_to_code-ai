"use client";

import React, { useState, useMemo } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Play,
  Square,
  ChevronDown,
  ChevronUp,
  Filter,
  Info,
  Clock,
  Gauge,
  Sliders,
  Database,
  Layers,
  Zap,
  RotateCcw,
  StopCircle,
} from "lucide-react";
import type { OpenApiSpecSummary } from "@/lib/contract/types";
import type {
  ResourceCheckDomain,
  ResourceScanRequest,
  ResourceScanResponse,
  ResourceSecurityFinding,
  ResourceOutcome,
  ResourceTargetEndpoint,
  ResourceSecurityPolicy,
} from "@/lib/security/resource-types";
import { generatePlannedResourceChecks } from "@/lib/security/resource-signatures";
import {
  MethodBadge,
  ResourceOutcomeBadge,
  SeverityBadge,
  CheckReadinessBadge,
} from "./Badges";

interface ResourceConsumptionScannerSubTabProps {
  baseUrl: string;
  specSummary: OpenApiSpecSummary | null;
  resourceTestResponse?: ResourceScanResponse | null;
  onRunResourceTests?: (request: ResourceScanRequest) => Promise<void>;
  onCancelResourceTests?: (token: string) => Promise<void>;
  resourceTestingRunning?: boolean;
  onNavigateToDiscovery?: () => void;
}

export default function ResourceConsumptionScannerSubTab({
  baseUrl,
  specSummary,
  resourceTestResponse,
  onRunResourceTests,
  onCancelResourceTests,
  resourceTestingRunning = false,
  onNavigateToDiscovery,
}: ResourceConsumptionScannerSubTabProps) {
  // Policy & execution configuration
  const [requestBudget, setRequestBudget] = useState<number>(10);
  const [documentedQuota, setDocumentedQuota] = useState<string>("");
  const [documentedMaxPageSize, setDocumentedMaxPageSize] = useState<string>("");
  const [latencyThresholdMs, setLatencyThresholdMs] = useState<number>(4000);
  const [allowRepeatedProbing, setAllowRepeatedProbing] = useState<boolean>(true);
  const [allowExpensiveProbing, setAllowExpensiveProbing] = useState<boolean>(false);
  const [currentCancellationToken, setCurrentCancellationToken] = useState<string>("");

  // Filters
  const [outcomeFilter, setOutcomeFilter] = useState<string>("ALL");
  const [domainFilter, setDomainFilter] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [expandedFindings, setExpandedFindings] = useState<Set<string>>(new Set());
  const [showPlannedChecks, setShowPlannedChecks] = useState<boolean>(false);

  // Transform spec summary endpoints to ResourceTargetEndpoint[]
  const targetEndpoints: ResourceTargetEndpoint[] = useMemo(() => {
    if (!specSummary?.operations) return [];
    return specSummary.operations.map((op) => ({
      operationId: op.operationId || `${op.method}_${op.path.replace(/\//g, "_")}`,
      method: op.method as any,
      path: op.path,
      summary: op.summary,
      description: op.description,
      authRequired: Boolean(op.security && op.security.length > 0),
      sampleHeaders: {},
      queryParams: op.parameters
        ?.filter((p) => p.in === "query")
        .reduce((acc, p) => ({ ...acc, [p.name]: p.schema?.default?.toString() || "10" }), {}),
      requestSchema: op.requestBody?.schema as any,
      responseSchema: op.responses?.["200"]?.schema as any,
      samplePayload: op.requestBody?.sampleBody,
    }));
  }, [specSummary]);

  // Current policy object
  const currentPolicy: ResourceSecurityPolicy = useMemo(() => ({
    requestBudget,
    documentedQuotaPerMinute: documentedQuota ? parseInt(documentedQuota, 10) : undefined,
    documentedMaxPageSize: documentedMaxPageSize ? parseInt(documentedMaxPageSize, 10) : undefined,
    latencyThresholdMs,
    allowRepeatedProbing,
    allowExpensiveProbing,
  }), [requestBudget, documentedQuota, documentedMaxPageSize, latencyThresholdMs, allowRepeatedProbing, allowExpensiveProbing]);

  // Generate planned checks preview
  const plannedChecks = useMemo(() => {
    if (targetEndpoints.length === 0) return [];
    return generatePlannedResourceChecks(targetEndpoints, currentPolicy);
  }, [targetEndpoints, currentPolicy]);

  const toggleFindingExpanded = (id: string) => {
    setExpandedFindings((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleStartScan = async () => {
    if (!onRunResourceTests || targetEndpoints.length === 0) return;
    const token = `token-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setCurrentCancellationToken(token);
    await onRunResourceTests({
      baseUrl,
      endpoints: targetEndpoints,
      policy: currentPolicy,
      cancellationToken: token,
    });
  };

  const handleCancelScan = async () => {
    if (onCancelResourceTests && currentCancellationToken) {
      await onCancelResourceTests(currentCancellationToken);
    }
  };

  // Filter findings
  const findings = resourceTestResponse?.findings || [];
  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      if (outcomeFilter !== "ALL" && f.outcome !== outcomeFilter) return false;
      if (domainFilter !== "ALL" && f.securityDomain !== domainFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchTitle = f.title.toLowerCase().includes(q);
        const matchDesc = f.description.toLowerCase().includes(q);
        const matchPath = f.affectedOperation.path.toLowerCase().includes(q);
        return matchTitle || matchDesc || matchPath;
      }
      return true;
    });
  }, [findings, outcomeFilter, domainFilter, searchQuery]);

  const summary = resourceTestResponse?.summary;
  const metrics = summary?.metrics;

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <Gauge className="w-5 h-5 text-indigo-400" />
              <h3 className="text-lg font-semibold text-slate-100">
                Automated Resource Consumption Security Scanner
              </h3>
              <span className="text-xs px-2 py-0.5 rounded font-mono bg-indigo-950 text-indigo-300 border border-indigo-800">
                OWASP API4:2023
              </span>
            </div>
            <p className="text-sm text-slate-400 mt-1">
              Evaluates rate limiting, pagination boundaries, request payload constraints, and expensive operations without denial-of-service or stress testing.
            </p>
          </div>

          <div className="flex items-center gap-2">
            {resourceTestingRunning ? (
              <button
                onClick={handleCancelScan}
                className="flex items-center gap-2 px-4 py-2 rounded-md bg-rose-600 hover:bg-rose-500 text-white font-medium text-sm transition-colors shadow-sm"
              >
                <StopCircle className="w-4 h-4" />
                Cancel Scan
              </button>
            ) : (
              <button
                onClick={handleStartScan}
                disabled={targetEndpoints.length === 0}
                className="flex items-center gap-2 px-4 py-2 rounded-md bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-medium text-sm transition-colors shadow-sm cursor-pointer disabled:cursor-not-allowed"
              >
                <Play className="w-4 h-4" />
                Run Resource Scan
              </button>
            )}
          </div>
        </div>

        {/* Policy & Safeguards Controls */}
        <div className="mt-5 pt-4 border-t border-slate-800/80 grid grid-cols-1 md:grid-cols-4 gap-4 text-xs">
          <div>
            <label className="block text-slate-400 font-medium mb-1">
              Request Budget (Max 30)
            </label>
            <div className="flex items-center gap-2">
              <input
                type="range"
                min="5"
                max="30"
                value={requestBudget}
                onChange={(e) => setRequestBudget(parseInt(e.target.value, 10))}
                className="w-full accent-indigo-500"
              />
              <span className="font-mono text-indigo-300 font-bold w-6 text-right">
                {requestBudget}
              </span>
            </div>
            <span className="text-[11px] text-slate-500">
              Strict execution ceiling
            </span>
          </div>

          <div>
            <label className="block text-slate-400 font-medium mb-1">
              Documented Quota (req/min)
            </label>
            <input
              type="number"
              placeholder="e.g. 5 (optional)"
              value={documentedQuota}
              onChange={(e) => setDocumentedQuota(e.target.value)}
              className="w-full px-2.5 py-1 rounded bg-slate-950 border border-slate-700 text-slate-200 focus:outline-none focus:border-indigo-500 text-xs"
            />
            <span className="text-[11px] text-slate-500">
              For quota compliance verification
            </span>
          </div>

          <div>
            <label className="block text-slate-400 font-medium mb-1">
              Latency Threshold (ms)
            </label>
            <input
              type="number"
              value={latencyThresholdMs}
              onChange={(e) => setLatencyThresholdMs(parseInt(e.target.value, 10) || 4000)}
              className="w-full px-2.5 py-1 rounded bg-slate-950 border border-slate-700 text-slate-200 focus:outline-none focus:border-indigo-500 text-xs"
            />
            <span className="text-[11px] text-slate-500">
              Immediate halt on latency breach
            </span>
          </div>

          <div className="space-y-1.5">
            <label className="block text-slate-400 font-medium">
              Execution Safeguard Toggles
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={allowExpensiveProbing}
                onChange={(e) => setAllowExpensiveProbing(e.target.checked)}
                className="rounded accent-indigo-500"
              />
              <span>Allow Expensive Operations Probe</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={allowRepeatedProbing}
                onChange={(e) => setAllowRepeatedProbing(e.target.checked)}
                className="rounded accent-indigo-500"
              />
              <span>Allow Repeated Sample Requests</span>
            </label>
          </div>
        </div>
      </div>

      {/* Observational Metrics Summary Dashboard */}
      {summary && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-medium">Compliance State</div>
            <div className="mt-1 flex items-center gap-2">
              {summary.overallCompliance === "COMPLIANT" && (
                <span className="inline-flex items-center gap-1.5 text-sm font-bold font-mono text-emerald-400">
                  <ShieldCheck className="w-4 h-4" /> COMPLIANT
                </span>
              )}
              {summary.overallCompliance === "NEEDS_REVIEW" && (
                <span className="inline-flex items-center gap-1.5 text-sm font-bold font-mono text-amber-400">
                  <AlertTriangle className="w-4 h-4" /> NEEDS REVIEW
                </span>
              )}
              {summary.overallCompliance === "VULNERABLE" && (
                <span className="inline-flex items-center gap-1.5 text-sm font-bold font-mono text-rose-400 animate-pulse">
                  <ShieldAlert className="w-4 h-4" /> VULNERABLE
                </span>
              )}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              {summary.confirmedVulnerabilities} confirmed, {summary.suspiciousIndicators} suspicious
            </div>
          </div>

          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-medium">Requests Executed</div>
            <div className="mt-1 text-xl font-bold font-mono text-indigo-300">
              {metrics?.requestsExecuted ?? 0}
              <span className="text-xs text-slate-500 font-normal"> / {requestBudget} budget</span>
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              {metrics?.requestsSkipped ?? 0} skipped (approval/safeguards)
            </div>
          </div>

          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-medium">Latency Profile (Min / Med / Max)</div>
            <div className="mt-1 font-mono text-sm font-semibold text-slate-200">
              {metrics?.minLatencyMs ?? 0}ms / {metrics?.medianLatencyMs ?? 0}ms / {metrics?.maxLatencyMs ?? 0}ms
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              Threshold: {latencyThresholdMs}ms
            </div>
          </div>

          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-medium">Rate Limit Signaling</div>
            <div className="mt-1 text-sm font-semibold font-mono text-slate-200">
              {metrics?.rateLimitEncountered ? (
                <span className="text-amber-400">429 Encountered</span>
              ) : (
                <span className="text-slate-400">Not Triggered</span>
              )}
            </div>
            <div className="text-[11px] text-slate-500 mt-1 truncate" title={metrics?.stopReason || "Completed normally"}>
              {metrics?.stopReason || "Execution completed"}
            </div>
          </div>
        </div>
      )}

      {/* Stop Reason Alert if applicable */}
      {metrics?.stopReason && (
        <div className="bg-slate-900/90 border border-indigo-900/60 rounded-md p-3 text-xs flex items-center justify-between text-indigo-200">
          <div className="flex items-center gap-2">
            <Info className="w-4 h-4 text-indigo-400 shrink-0" />
            <span>
              <strong>Execution Notice:</strong> {metrics.stopReason}
            </span>
          </div>
        </div>
      )}

      {/* Planned Checks Collapsible */}
      <div className="border border-slate-800 rounded-lg bg-slate-950/40 overflow-hidden">
        <button
          onClick={() => setShowPlannedChecks(!showPlannedChecks)}
          className="w-full px-4 py-3 flex items-center justify-between text-sm font-medium text-slate-300 hover:bg-slate-900/50 transition-colors cursor-pointer"
        >
          <div className="flex items-center gap-2">
            <Layers className="w-4 h-4 text-indigo-400" />
            <span>Planned Resource Checks ({plannedChecks.length})</span>
          </div>
          {showPlannedChecks ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>

        {showPlannedChecks && (
          <div className="p-4 border-t border-slate-800 space-y-2 text-xs">
            {plannedChecks.map((check) => (
              <div
                key={check.id}
                className="p-2.5 rounded border border-slate-800/80 bg-slate-900/40 flex flex-col md:flex-row md:items-center justify-between gap-2"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <MethodBadge method={check.targetOperation.method} />
                    <span className="font-mono text-slate-200">{check.targetOperation.path}</span>
                    <span className="text-slate-500 font-mono text-[11px]">• {check.securityDomain}</span>
                  </div>
                  <p className="text-slate-400 text-xs mt-1">{check.generationReason}</p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <CheckReadinessBadge readiness={check.readinessStatus} />
                  <span className="text-[11px] text-slate-500 font-mono">
                    ~{check.estimatedRequests} reqs
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Findings Section */}
      <div className="space-y-4">
        {/* Filter Bar */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2">
            <span className="font-semibold text-slate-300">
              Findings ({filteredFindings.length})
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={domainFilter}
              onChange={(e) => setDomainFilter(e.target.value)}
              className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300 text-xs focus:outline-none"
            >
              <option value="ALL">All Domains</option>
              <option value="RATE_LIMITING">Rate Limiting</option>
              <option value="PAGINATION_CONTROLS">Pagination Controls</option>
              <option value="PAYLOAD_RESTRICTIONS">Payload Restrictions</option>
              <option value="EXPENSIVE_OPERATIONS">Expensive Operations</option>
            </select>

            <select
              value={outcomeFilter}
              onChange={(e) => setOutcomeFilter(e.target.value)}
              className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300 text-xs focus:outline-none"
            >
              <option value="ALL">All Outcomes</option>
              <option value="CONFIRMED_VULNERABILITY">Confirmed Vulnerability</option>
              <option value="SUSPICIOUS_INDICATOR">Suspicious Indicator</option>
              <option value="SECURITY_RECOMMENDATION">Recommendation</option>
              <option value="NO_VULNERABILITY_OBSERVED">Clean / Protected</option>
              <option value="NEEDS_APPROVAL">Needs Approval</option>
              <option value="INCONCLUSIVE">Inconclusive</option>
            </select>

            <input
              type="text"
              placeholder="Search findings..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300 text-xs focus:outline-none w-44"
            />
          </div>
        </div>

        {/* Findings List */}
        {filteredFindings.length === 0 ? (
          <div className="p-8 text-center border border-slate-800 rounded-lg bg-slate-900/30 text-slate-400 text-sm">
            {findings.length === 0
              ? "No scan findings yet. Click 'Run Resource Scan' to evaluate rate limits, pagination, and payload constraints."
              : "No findings match the selected filter."}
          </div>
        ) : (
          <div className="space-y-3">
            {filteredFindings.map((finding) => {
              const isExpanded = expandedFindings.has(finding.id);
              return (
                <div
                  key={finding.id}
                  className="border border-slate-800 rounded-lg bg-slate-900/50 overflow-hidden text-xs"
                >
                  <div
                    onClick={() => toggleFindingExpanded(finding.id)}
                    className="p-3.5 flex items-start justify-between gap-3 cursor-pointer hover:bg-slate-800/40 transition-colors"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <ResourceOutcomeBadge outcome={finding.outcome} />
                        <SeverityBadge severity={finding.severity} />
                        <MethodBadge method={finding.affectedOperation.method} />
                        <span className="font-mono text-slate-300">
                          {finding.affectedOperation.path}
                        </span>
                        {finding.affectedParameterOrHeader && (
                          <span className="px-1.5 py-0.5 rounded bg-slate-800 text-indigo-300 font-mono text-[10px]">
                            {finding.affectedParameterOrHeader}
                          </span>
                        )}
                      </div>
                      <h4 className="text-sm font-semibold text-slate-200">{finding.title}</h4>
                      <p className="text-slate-400 text-xs line-clamp-1">{finding.description}</p>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-[11px] font-mono text-slate-500">
                        {finding.owaspCategory}
                      </span>
                      {isExpanded ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="p-4 border-t border-slate-800 bg-slate-950/40 space-y-3">
                      <div>
                        <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
                          Description
                        </div>
                        <p className="text-slate-300 mt-0.5 leading-relaxed">{finding.description}</p>
                      </div>

                      {/* Evidence Block */}
                      <div>
                        <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                          Evidence
                        </div>
                        <div className="bg-slate-950 p-3 rounded border border-slate-800/80 font-mono text-[11px] text-slate-300 space-y-1.5">
                          {finding.evidence.requestUrl && (
                            <div>
                              <span className="text-slate-500">Target URL: </span>
                              <span className="text-indigo-300">{finding.evidence.requestUrl}</span>
                            </div>
                          )}
                          {finding.evidence.responseStatus !== undefined && (
                            <div>
                              <span className="text-slate-500">Response Status: </span>
                              <span className="text-emerald-400">{finding.evidence.responseStatus}</span>
                            </div>
                          )}
                          {finding.evidence.rateLimitHeaders?.allRawHeaders && (
                            <div>
                              <div className="text-slate-500">RateLimit Headers:</div>
                              <pre className="text-slate-300 pl-2">
                                {JSON.stringify(finding.evidence.rateLimitHeaders.allRawHeaders, null, 2)}
                              </pre>
                            </div>
                          )}
                          {finding.evidence.evidenceNotes && finding.evidence.evidenceNotes.length > 0 && (
                            <div>
                              <div className="text-slate-500">Diagnostic Notes:</div>
                              <ul className="list-disc list-inside text-slate-300 pl-1">
                                {finding.evidence.evidenceNotes.map((note, idx) => (
                                  <li key={idx}>{note}</li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </div>
                      </div>

                      {/* Remediation Block */}
                      <div>
                        <div className="text-[11px] font-semibold text-emerald-400 uppercase tracking-wider mb-0.5">
                          Remediation Guidance
                        </div>
                        <p className="text-slate-300 leading-relaxed bg-emerald-950/20 border border-emerald-900/40 p-2.5 rounded">
                          {finding.remediation}
                        </p>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
