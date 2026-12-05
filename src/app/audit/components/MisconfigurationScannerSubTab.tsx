"use client";

import React, { useState, useMemo } from "react";
import {
  FileText,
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
  Lock,
  Globe,
  Cookie,
  Database,
  Terminal,
} from "lucide-react";
import type { OpenApiSpecSummary } from "@/lib/contract/types";
import type {
  MisconfigCheckDomain,
  MisconfigScanRequest,
  MisconfigScanResponse,
  MisconfigSecurityFinding,
  MisconfigOutcome,
  MisconfigTargetEndpoint,
  DeploymentEnvironmentPolicy,
} from "@/lib/security/misconfig-types";
import { generatePlannedMisconfigChecks } from "@/lib/security/misconfig-signatures";
import {
  MethodBadge,
  MisconfigOutcomeBadge,
  SeverityBadge,
  CheckReadinessBadge,
} from "./Badges";

interface MisconfigurationScannerSubTabProps {
  baseUrl: string;
  specSummary: OpenApiSpecSummary | null;
  misconfigTestResponse?: MisconfigScanResponse | null;
  onRunMisconfigTests?: (request: MisconfigScanRequest) => Promise<void>;
  misconfigTestingRunning?: boolean;
  onNavigateToDiscovery?: () => void;
}

const DOMAINS: { id: MisconfigCheckDomain; label: string; desc: string; icon: any }[] = [
  {
    id: "CORS_CONFIGURATION",
    label: "CORS Security",
    desc: "Reflected origins, wildcard credentials, null origin, preflight consistency",
    icon: Globe,
  },
  {
    id: "SECURITY_HEADERS",
    label: "HTTP Security Headers",
    desc: "HSTS, X-Content-Type-Options: nosniff, CSP, X-Frame-Options, Referrer-Policy",
    icon: ShieldAlert,
  },
  {
    id: "COOKIE_SECURITY",
    label: "Cookie Security",
    desc: "Secure, HttpOnly, SameSite attributes, session vs preference cookie scoping",
    icon: Cookie,
  },
  {
    id: "CACHE_CONTROL",
    label: "Cache Security",
    desc: "Authenticated response caching, no-store directives, Vary: Authorization/Cookie",
    icon: Database,
  },
  {
    id: "TRANSPORT_SECURITY",
    label: "Transport Security",
    desc: "Cleartext credentials over HTTP, HTTPS enforcement, TLS verification",
    icon: Lock,
  },
  {
    id: "CONFIGURATION_DISCLOSURE",
    label: "Configuration Disclosure",
    desc: "Server banners, X-Powered-By, stack traces, internal development indicators",
    icon: Terminal,
  },
];

export default function MisconfigurationScannerSubTab({
  baseUrl,
  specSummary,
  misconfigTestResponse,
  onRunMisconfigTests,
  misconfigTestingRunning = false,
  onNavigateToDiscovery,
}: MisconfigurationScannerSubTabProps) {
  // Domain selection
  const [selectedDomains, setSelectedDomains] = useState<Set<MisconfigCheckDomain>>(
    new Set([
      "CORS_CONFIGURATION",
      "SECURITY_HEADERS",
      "COOKIE_SECURITY",
      "CACHE_CONTROL",
      "TRANSPORT_SECURITY",
      "CONFIGURATION_DISCLOSURE",
    ])
  );

  // Environment policy
  const [isProduction, setIsProduction] = useState(false);
  const [isPublicApi, setIsPublicApi] = useState(false);
  const [requiresHttps, setRequiresHttps] = useState(false);

  // Filters & UI state
  const [outcomeFilter, setOutcomeFilter] = useState<string>("ALL");
  const [domainFilter, setDomainFilter] = useState<string>("ALL");
  const [expandedFindings, setExpandedFindings] = useState<Set<string>>(new Set());
  const [showPlannedChecks, setShowPlannedChecks] = useState(false);

  // Build target endpoints from spec summary
  const targetEndpoints: MisconfigTargetEndpoint[] = useMemo(() => {
    if (!specSummary?.operations || specSummary.operations.length === 0) {
      return [
        {
          operationId: "get-health",
          method: "GET",
          path: "/health",
        },
      ];
    }

    return specSummary.operations.map((op) => ({
      operationId: op.operationId || `${op.method.toLowerCase()}-${op.path.replace(/\//g, "-")}`,
      method: op.method,
      path: op.path,
      authRequired: Boolean(op.security && op.security.length > 0),
    }));
  }, [specSummary]);

  const envPolicy: DeploymentEnvironmentPolicy = useMemo(
    () => ({
      isProduction,
      isPublicApi,
      requiresHttps,
    }),
    [isProduction, isPublicApi, requiresHttps]
  );

  // Planned checks
  const plannedChecks = useMemo(() => {
    return generatePlannedMisconfigChecks(
      targetEndpoints,
      Array.from(selectedDomains),
      envPolicy
    );
  }, [targetEndpoints, selectedDomains, envPolicy]);

  const toggleDomain = (domain: MisconfigCheckDomain) => {
    setSelectedDomains((prev) => {
      const next = new Set(prev);
      if (next.has(domain)) next.delete(domain);
      else next.add(domain);
      return next;
    });
  };

  const toggleSelectAllDomains = () => {
    if (selectedDomains.size === DOMAINS.length) {
      setSelectedDomains(new Set());
    } else {
      setSelectedDomains(new Set(DOMAINS.map((d) => d.id)));
    }
  };

  const toggleExpand = (id: string) => {
    setExpandedFindings((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleRun = async () => {
    if (!onRunMisconfigTests) return;
    await onRunMisconfigTests({
      baseUrl,
      targets: targetEndpoints,
      enabledDomains: Array.from(selectedDomains),
      environmentPolicy: envPolicy,
      requestBudgetLimit: 50,
      timeoutMs: 4000,
    });
  };

  // Filter findings
  const filteredFindings = useMemo(() => {
    if (!misconfigTestResponse?.findings) return [];
    return misconfigTestResponse.findings.filter((f) => {
      if (outcomeFilter !== "ALL" && f.outcome !== outcomeFilter) return false;
      if (domainFilter !== "ALL" && f.securityDomain !== domainFilter) return false;
      return true;
    });
  }, [misconfigTestResponse, outcomeFilter, domainFilter]);

  const summary = misconfigTestResponse?.summary;

  return (
    <div className="space-y-6">
      {/* ── HEADER & RUN BAR ── */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-4 rounded-xl bg-slate-900/60 border border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-base font-semibold text-slate-100">
              Security Misconfiguration Scanner
            </h3>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-950 text-amber-300 border border-amber-800">
              OWASP API8:2023
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Automated, evidence-based audit of CORS policies, HTTP security headers, cookies, cache boundaries, and transport security.
          </p>
        </div>

        <button
          onClick={handleRun}
          disabled={misconfigTestingRunning || selectedDomains.size === 0}
          className="flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg text-xs font-semibold text-white bg-amber-600 hover:bg-amber-500 disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-amber-950/40 transition-all shrink-0"
        >
          {misconfigTestingRunning ? (
            <>
              <Clock className="w-4 h-4 animate-spin" />
              Scanning Misconfigurations...
            </>
          ) : (
            <>
              <Play className="w-4 h-4" />
              Run Misconfiguration Scan ({plannedChecks.length} Checks)
            </>
          )}
        </button>
      </div>

      {/* ── DOMAIN SELECTION GRID ── */}
      <div className="p-4 rounded-xl bg-slate-900/40 border border-slate-800 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
            <Layers className="w-3.5 h-3.5 text-amber-400" />
            <span>Audit Domains ({selectedDomains.size}/{DOMAINS.length} enabled)</span>
          </div>
          <button
            onClick={toggleSelectAllDomains}
            className="text-xs text-amber-400 hover:text-amber-300 transition-colors"
          >
            {selectedDomains.size === DOMAINS.length ? "Deselect All" : "Select All"}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {DOMAINS.map((domain) => {
            const isSelected = selectedDomains.has(domain.id);
            const Icon = domain.icon;
            return (
              <div
                key={domain.id}
                onClick={() => toggleDomain(domain.id)}
                className={`p-3 rounded-lg border text-left cursor-pointer transition-all ${
                  isSelected
                    ? "bg-amber-950/20 border-amber-800/60 text-slate-200"
                    : "bg-slate-950/40 border-slate-800 text-slate-400 opacity-60 hover:opacity-80"
                }`}
              >
                <div className="flex items-start gap-2.5">
                  <div className="mt-0.5">
                    {isSelected ? (
                      <CheckSquare className="w-4 h-4 text-amber-400" />
                    ) : (
                      <Square className="w-4 h-4 text-slate-600" />
                    )}
                  </div>
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <Icon className="w-3.5 h-3.5 text-amber-400" />
                      <span className="text-xs font-semibold text-slate-200">
                        {domain.label}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-1 leading-snug">
                      {domain.desc}
                    </p>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* ── ENVIRONMENT & CONTEXT POLICIES ── */}
      <div className="p-4 rounded-xl bg-slate-900/40 border border-slate-800 space-y-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
          <Info className="w-3.5 h-3.5 text-blue-400" />
          <span>Deployment Environment Context & Policies</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <label className="flex items-center gap-2.5 p-2.5 rounded-lg border border-slate-800 bg-slate-950/50 cursor-pointer hover:border-slate-700">
            <input
              type="checkbox"
              checked={isProduction}
              onChange={(e) => setIsProduction(e.target.checked)}
              className="rounded border-slate-700 text-amber-500 focus:ring-0"
            />
            <div>
              <span className="text-xs font-medium text-slate-200">Production Mode</span>
              <p className="text-[10px] text-slate-400">Strict HSTS, Secure cookies, no stack traces</p>
            </div>
          </label>

          <label className="flex items-center gap-2.5 p-2.5 rounded-lg border border-slate-800 bg-slate-950/50 cursor-pointer hover:border-slate-700">
            <input
              type="checkbox"
              checked={isPublicApi}
              onChange={(e) => setIsPublicApi(e.target.checked)}
              className="rounded border-slate-700 text-amber-500 focus:ring-0"
            />
            <div>
              <span className="text-xs font-medium text-slate-200">Public API</span>
              <p className="text-[10px] text-slate-400">Wildcard CORS ('*') is permitted without credentials</p>
            </div>
          </label>

          <label className="flex items-center gap-2.5 p-2.5 rounded-lg border border-slate-800 bg-slate-950/50 cursor-pointer hover:border-slate-700">
            <input
              type="checkbox"
              checked={requiresHttps}
              onChange={(e) => setRequiresHttps(e.target.checked)}
              className="rounded border-slate-700 text-amber-500 focus:ring-0"
            />
            <div>
              <span className="text-xs font-medium text-slate-200">Require HTTPS</span>
              <p className="text-[10px] text-slate-400">Flag cleartext HTTP transmission as critical</p>
            </div>
          </label>
        </div>
      </div>

      {/* ── PLANNED CHECKS COLLAPSIBLE ── */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/30 overflow-hidden">
        <button
          onClick={() => setShowPlannedChecks(!showPlannedChecks)}
          className="w-full flex items-center justify-between p-3.5 text-xs font-semibold text-slate-300 hover:bg-slate-800/40 transition-colors"
        >
          <div className="flex items-center gap-2">
            <FileText className="w-3.5 h-3.5 text-slate-400" />
            <span>Planned Security Checks ({plannedChecks.length})</span>
          </div>
          {showPlannedChecks ? (
            <ChevronUp className="w-4 h-4 text-slate-500" />
          ) : (
            <ChevronDown className="w-4 h-4 text-slate-500" />
          )}
        </button>

        {showPlannedChecks && (
          <div className="p-3.5 border-t border-slate-800 max-h-72 overflow-y-auto space-y-2">
            {plannedChecks.map((plan) => (
              <div
                key={plan.id}
                className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80 flex flex-col md:flex-row md:items-center justify-between gap-2 text-xs"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[10px] text-slate-400 font-bold">
                      {plan.securityDomain}
                    </span>
                    <span className="text-slate-600">•</span>
                    <MethodBadge method={plan.targetOperation.method} />
                    <span className="font-mono text-slate-300 text-[11px]">
                      {plan.targetOperation.path}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">{plan.generationReason}</p>
                </div>
                <CheckReadinessBadge readiness={plan.readinessStatus} />
              </div>
            ))}
          </div>
        )}
      </div>

      {/* ── SCAN RESULTS SUMMARY CARDS ── */}
      {summary && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            <div className="p-3.5 rounded-xl bg-slate-900/60 border border-slate-800">
              <span className="text-[10px] uppercase font-mono tracking-wider text-slate-400">
                Total Checks
              </span>
              <div className="text-xl font-bold font-mono text-slate-200 mt-1">
                {summary.totalChecks}
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-rose-950/20 border border-rose-900/40">
              <span className="text-[10px] uppercase font-mono tracking-wider text-rose-400">
                Confirmed Vulns
              </span>
              <div className="text-xl font-bold font-mono text-rose-300 mt-1">
                {summary.confirmedVulnerabilities}
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-amber-950/20 border border-amber-900/40">
              <span className="text-[10px] uppercase font-mono tracking-wider text-amber-400">
                Suspicious
              </span>
              <div className="text-xl font-bold font-mono text-amber-300 mt-1">
                {summary.suspiciousIndicators}
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-blue-950/20 border border-blue-900/40">
              <span className="text-[10px] uppercase font-mono tracking-wider text-blue-400">
                Recommendations
              </span>
              <div className="text-xl font-bold font-mono text-blue-300 mt-1">
                {summary.recommendations}
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-emerald-950/20 border border-emerald-900/40">
              <span className="text-[10px] uppercase font-mono tracking-wider text-emerald-400">
                Clean (Secure)
              </span>
              <div className="text-xl font-bold font-mono text-emerald-300 mt-1">
                {summary.noVulnerabilityObserved}
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-slate-900/60 border border-slate-800">
              <span className="text-[10px] uppercase font-mono tracking-wider text-slate-400">
                Scan Time
              </span>
              <div className="text-xl font-bold font-mono text-slate-300 mt-1">
                {summary.durationMs}ms
              </div>
            </div>
          </div>

          {/* ── FINDINGS FILTER & LIST ── */}
          <div className="p-4 rounded-xl bg-slate-900/40 border border-slate-800 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-amber-400" />
                <span className="text-xs font-semibold text-slate-200">
                  Security Misconfiguration Findings ({filteredFindings.length})
                </span>
              </div>

              <div className="flex items-center gap-2">
                <Filter className="w-3.5 h-3.5 text-slate-400" />
                <select
                  value={domainFilter}
                  onChange={(e) => setDomainFilter(e.target.value)}
                  className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1 text-xs text-slate-300 focus:outline-none focus:border-amber-500 font-mono"
                >
                  <option value="ALL">All Domains</option>
                  {DOMAINS.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.label}
                    </option>
                  ))}
                </select>

                <select
                  value={outcomeFilter}
                  onChange={(e) => setOutcomeFilter(e.target.value)}
                  className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1 text-xs text-slate-300 focus:outline-none focus:border-amber-500 font-mono"
                >
                  <option value="ALL">All Outcomes</option>
                  <option value="CONFIRMED_VULNERABILITY">Confirmed Misconfig</option>
                  <option value="SUSPICIOUS_INDICATOR">Suspicious Indicator</option>
                  <option value="SECURITY_RECOMMENDATION">Recommendation</option>
                  <option value="NO_VULNERABILITY_OBSERVED">Clean (Secure)</option>
                </select>
              </div>
            </div>

            {filteredFindings.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">
                No findings match the current filters.
              </div>
            ) : (
              <div className="space-y-2.5">
                {filteredFindings.map((finding) => {
                  const isExpanded = expandedFindings.has(finding.id);
                  return (
                    <div
                      key={finding.id}
                      className="rounded-lg border border-slate-800 bg-slate-950/70 overflow-hidden text-xs transition-colors hover:border-slate-700"
                    >
                      <div
                        onClick={() => toggleExpand(finding.id)}
                        className="p-3 flex items-start justify-between gap-3 cursor-pointer select-none"
                      >
                        <div className="min-w-0 space-y-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <MisconfigOutcomeBadge outcome={finding.outcome} />
                            <SeverityBadge severity={finding.severity} />
                            <span className="font-mono text-[10px] text-slate-400 font-bold">
                              {finding.securityDomain}
                            </span>
                            {finding.cweId && (
                              <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                                {finding.cweId}
                              </span>
                            )}
                          </div>
                          <div className="font-semibold text-slate-200">
                            {finding.title}
                          </div>
                          <div className="flex items-center gap-2 text-slate-400 font-mono text-[11px]">
                            <MethodBadge method={finding.affectedOperation.method} />
                            <span>{finding.affectedOperation.path}</span>
                            {finding.affectedHeaderOrDirective && (
                              <>
                                <span className="text-slate-600">•</span>
                                <span className="text-slate-400 truncate">
                                  {finding.affectedHeaderOrDirective}
                                </span>
                              </>
                            )}
                          </div>
                        </div>

                        <div className="mt-1 shrink-0 text-slate-500">
                          {isExpanded ? (
                            <ChevronUp className="w-4 h-4" />
                          ) : (
                            <ChevronDown className="w-4 h-4" />
                          )}
                        </div>
                      </div>

                      {/* Expandable Details */}
                      {isExpanded && (
                        <div className="p-3.5 border-t border-slate-800/80 bg-slate-900/30 space-y-3">
                          <div>
                            <span className="text-[10px] uppercase font-mono tracking-wider text-slate-400">
                              Description & Impact
                            </span>
                            <p className="text-slate-300 mt-1 leading-relaxed">
                              {finding.description}
                            </p>
                          </div>

                          {finding.evidence && (
                            <div>
                              <span className="text-[10px] uppercase font-mono tracking-wider text-slate-400">
                                Sanitized Empirical Evidence
                              </span>
                              <div className="mt-1 p-2.5 rounded bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 space-y-1">
                                {finding.evidence.requestUrl && (
                                  <div>
                                    <span className="text-slate-500">URL: </span>
                                    <span>{finding.evidence.requestUrl}</span>
                                  </div>
                                )}
                                {finding.evidence.requestHeaders && (
                                  <div>
                                    <span className="text-slate-500">Request Headers: </span>
                                    <span>{JSON.stringify(finding.evidence.requestHeaders)}</span>
                                  </div>
                                )}
                                {finding.evidence.responseHeaders && (
                                  <div>
                                    <span className="text-slate-500">Response Headers: </span>
                                    <span>{JSON.stringify(finding.evidence.responseHeaders)}</span>
                                  </div>
                                )}
                                {finding.evidence.evidenceNotes && (
                                  <div className="pt-1 text-slate-400">
                                    {finding.evidence.evidenceNotes.map((note, idx) => (
                                      <div key={idx}>• {note}</div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            </div>
                          )}

                          <div className="p-2.5 rounded bg-amber-950/20 border border-amber-900/40">
                            <span className="text-[10px] uppercase font-mono tracking-wider text-amber-300 font-bold">
                              Remediation
                            </span>
                            <p className="text-amber-200 mt-1 text-[11px] leading-relaxed">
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
      )}
    </div>
  );
}
