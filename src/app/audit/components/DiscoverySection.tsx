"use client";

import React, { useState, useRef } from "react";
import {
  Upload,
  Search,
  Plus,
  Trash2,
  Lock,
  Layers,
  FileCode2,
  Clock,
  AlertCircle,
  Sparkles,
  ChevronRight,
  ChevronDown,
  CheckCircle2,
} from "lucide-react";
import type {
  OpenApiSpecSummary,
  DiscoveredOperation,
} from "@/lib/contract/types";
import type {
  ApiInventory,
  ManualEndpointDefinition,
  UrlDiscoveryResult,
  UrlDiscoveryProbe,
} from "@/lib/domains/types";
import { MethodBadge, OriginBadge } from "./Badges";
import type { HttpMethod } from "@/lib/tester/types";

interface DiscoverySectionProps {
  discoveryMode: "import" | "url" | "manual";
  onSelectMode: (mode: "import" | "url" | "manual") => void;
  specInput: string;
  onSpecInputChange: (content: string) => void;
  specSummary: OpenApiSpecSummary | null;
  apiInventory: ApiInventory | null;
  parseLoading: boolean;
  parseError: string;
  onParseSpec: (content?: string) => Promise<void>;
  probeBaseUrl: string;
  onProbeBaseUrlChange: (url: string) => void;
  probeLoading: boolean;
  probeResult: UrlDiscoveryResult | null;
  onProbeUrl: () => Promise<void>;
  manualTitle: string;
  onManualTitleChange: (title: string) => void;
  manualEndpoints: ManualEndpointDefinition[];
  onManualEndpointsChange: (endpoints: ManualEndpointDefinition[]) => void;
  onManualSubmit: () => Promise<void>;
  onNavigateToContract: () => void;
}

export function DiscoverySection({
  discoveryMode,
  onSelectMode,
  specInput,
  onSpecInputChange,
  specSummary,
  apiInventory,
  parseLoading,
  parseError,
  onParseSpec,
  probeBaseUrl,
  onProbeBaseUrlChange,
  probeLoading,
  probeResult,
  onProbeUrl,
  manualTitle,
  onManualTitleChange,
  manualEndpoints,
  onManualEndpointsChange,
  onManualSubmit,
  onNavigateToContract,
}: DiscoverySectionProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [searchFilter, setSearchFilter] = useState("");
  const [methodFilter, setMethodFilter] = useState<string>("ALL");
  const [selectedOperation, setSelectedOperation] = useState<DiscoveredOperation | null>(null);

  // File Upload Handler
  function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      const content = event.target?.result as string;
      if (content) {
        onSpecInputChange(content);
        onParseSpec(content);
      }
    };
    reader.readAsText(file);
  }

  // Filter operations
  const operations = specSummary?.operations || [];
  const filteredOperations = operations.filter((op) => {
    const matchesMethod = methodFilter === "ALL" || op.method === methodFilter;
    const matchesSearch =
      searchFilter === "" ||
      op.path.toLowerCase().includes(searchFilter.toLowerCase()) ||
      op.summary.toLowerCase().includes(searchFilter.toLowerCase()) ||
      op.operationId.toLowerCase().includes(searchFilter.toLowerCase());
    return matchesMethod && matchesSearch;
  });

  return (
    <div className="space-y-6">
      {/* Discovery Ingestion Options Card */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 space-y-4 shadow-xl">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
              <Layers size={16} className="text-blue-400" />
              API Discovery & Ingestion Mode
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Choose how to provide your target API specification to begin discovery
            </p>
          </div>

          <div className="flex items-center gap-1.5 bg-slate-950 p-1 rounded-xl border border-slate-800">
            <button
              type="button"
              onClick={() => onSelectMode("import")}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                discoveryMode === "import" ? "bg-blue-600 text-white shadow" : "text-slate-400 hover:text-white"
              }`}
            >
              Mode A: OpenAPI Import
            </button>
            <button
              type="button"
              onClick={() => onSelectMode("url")}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                discoveryMode === "url" ? "bg-blue-600 text-white shadow" : "text-slate-400 hover:text-white"
              }`}
            >
              Mode B: URL Probe
            </button>
            <button
              type="button"
              onClick={() => onSelectMode("manual")}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                discoveryMode === "manual" ? "bg-blue-600 text-white shadow" : "text-slate-400 hover:text-white"
              }`}
            >
              Mode C: Manual Endpoints
            </button>
          </div>
        </div>

        {/* Mode A: Import */}
        {discoveryMode === "import" && (
          <div className="space-y-3 pt-2">
            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-400">
                Paste OpenAPI 3.0.x or 3.1.x specification (JSON or YAML) or upload a file:
              </span>
              <div className="flex items-center gap-2">
                <input
                  type="file"
                  ref={fileInputRef}
                  onChange={handleFileUpload}
                  accept=".json,.yaml,.yml"
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-950 hover:bg-slate-800 text-xs text-slate-300 hover:text-white transition"
                >
                  <Upload size={14} /> Upload Specification
                </button>
              </div>
            </div>

            <textarea
              value={specInput}
              onChange={(e) => onSpecInputChange(e.target.value)}
              rows={8}
              placeholder="Paste OpenAPI JSON or YAML document here..."
              className="w-full rounded-xl border border-slate-800 bg-slate-950 p-3.5 text-xs font-mono text-slate-200 focus:border-blue-500 focus:outline-none"
            />

            <div className="flex justify-between items-center">
              <span className="text-[11px] text-slate-500 font-mono">
                Supports OpenAPI 3.0.x & 3.1.x • JSON/YAML • Max 5MB • Safe internal $ref resolution
              </span>
              <button
                type="button"
                onClick={() => onParseSpec()}
                disabled={parseLoading || !specInput.trim()}
                className="flex items-center gap-2 rounded-xl bg-blue-600 px-5 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50 transition shadow-lg shadow-blue-500/20"
              >
                {parseLoading ? (
                  <>
                    <Clock size={14} className="animate-spin" /> Ingesting & Discovering...
                  </>
                ) : (
                  <>
                    <Search size={14} /> Ingest & Discover Endpoints
                  </>
                )}
              </button>
            </div>
          </div>
        )}

        {/* Mode B: URL Probe */}
        {discoveryMode === "url" && (
          <div className="space-y-4 pt-2">
            <div className="flex flex-col sm:flex-row items-center gap-2">
              <input
                type="text"
                value={probeBaseUrl}
                onChange={(e) => onProbeBaseUrlChange(e.target.value)}
                placeholder="http://localhost:3001"
                className="flex-1 w-full rounded-xl border border-slate-800 bg-slate-950 px-3.5 py-2.5 text-xs font-mono text-white focus:border-blue-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={onProbeUrl}
                disabled={probeLoading || !probeBaseUrl.trim()}
                className="w-full sm:w-auto flex items-center justify-center gap-2 rounded-xl bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50 transition shrink-0"
              >
                {probeLoading ? (
                  <>
                    <Clock size={14} className="animate-spin" /> Probing Standard Paths...
                  </>
                ) : (
                  <>
                    <Search size={14} /> Probe & Discover API
                  </>
                )}
              </button>
            </div>

            <p className="text-[11px] text-slate-400">
              Probes standard documentation paths (/openapi.json, /swagger.json, /api-docs, /v3/api-docs) using hardened HTTP transport with connection-level SSRF defense.
            </p>

            {probeResult && (
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-3 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-white">Discovery Probe Trace:</span>
                  <span className={probeResult.success ? "text-emerald-400 font-bold" : "text-amber-400 font-bold"}>
                    {probeResult.success ? "Documentation Located" : "No Spec Found at Standard Paths"}
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-2 text-xs">
                  {probeResult.probes.map((p: UrlDiscoveryProbe, i: number) => (
                    <div
                      key={i}
                      className={`p-2 rounded-lg border font-mono ${
                        p.found
                          ? "border-emerald-800 bg-emerald-950/30 text-emerald-300"
                          : "border-slate-800 bg-slate-900/50 text-slate-400"
                      }`}
                    >
                      <p className="font-bold truncate">{p.path}</p>
                      <p className="text-[10px] mt-0.5">
                        Status: {p.status ?? "Error"} ({p.durationMs}ms)
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {/* Mode C: Manual Modeling */}
        {discoveryMode === "manual" && (
          <div className="space-y-4 pt-2">
            <div className="flex flex-col sm:flex-row items-center gap-3">
              <div className="flex-1 w-full">
                <label className="text-xs text-slate-400 block mb-1">API Title:</label>
                <input
                  type="text"
                  value={manualTitle}
                  onChange={(e) => onManualTitleChange(e.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white focus:outline-none"
                />
              </div>
              <button
                type="button"
                onClick={() =>
                  onManualEndpointsChange([
                    ...manualEndpoints,
                    {
                      id: `ep-${manualEndpoints.length + 1}`,
                      path: "/resource",
                      method: "POST",
                      summary: "Create resource",
                      parameters: [],
                      expectedStatus: 201,
                      authRequired: false,
                    },
                  ])
                }
                className="mt-4 flex items-center gap-1.5 px-3 py-2 rounded-xl border border-slate-800 bg-slate-950 hover:bg-slate-800 text-xs text-slate-300"
              >
                <Plus size={14} /> Add Endpoint
              </button>
            </div>

            <div className="space-y-2">
              {manualEndpoints.map((ep, idx) => (
                <div
                  key={ep.id}
                  className="p-3 rounded-xl border border-slate-800 bg-slate-950 grid grid-cols-1 md:grid-cols-12 gap-2 items-center text-xs"
                >
                  <div className="md:col-span-2">
                    <select
                      value={ep.method}
                      onChange={(e) => {
                        const updated = [...manualEndpoints];
                        updated[idx].method = e.target.value as HttpMethod;
                        onManualEndpointsChange(updated);
                      }}
                      className="w-full bg-slate-900 border border-slate-800 rounded-lg p-1.5 text-white font-mono"
                    >
                      <option value="GET">GET</option>
                      <option value="POST">POST</option>
                      <option value="PUT">PUT</option>
                      <option value="PATCH">PATCH</option>
                      <option value="DELETE">DELETE</option>
                    </select>
                  </div>

                  <div className="md:col-span-4">
                    <input
                      type="text"
                      value={ep.path}
                      onChange={(e) => {
                        const updated = [...manualEndpoints];
                        updated[idx].path = e.target.value;
                        onManualEndpointsChange(updated);
                      }}
                      placeholder="/resource/{id}"
                      className="w-full bg-slate-900 border border-slate-800 rounded-lg p-1.5 text-white font-mono"
                    />
                  </div>

                  <div className="md:col-span-3">
                    <input
                      type="text"
                      value={ep.summary || ""}
                      onChange={(e) => {
                        const updated = [...manualEndpoints];
                        updated[idx].summary = e.target.value;
                        onManualEndpointsChange(updated);
                      }}
                      placeholder="Summary description"
                      className="w-full bg-slate-900 border border-slate-800 rounded-lg p-1.5 text-white"
                    />
                  </div>

                  <div className="md:col-span-2 flex items-center gap-2">
                    <label className="flex items-center gap-1.5 text-[11px] text-slate-400">
                      <input
                        type="checkbox"
                        checked={ep.authRequired || false}
                        onChange={(e) => {
                          const updated = [...manualEndpoints];
                          updated[idx].authRequired = e.target.checked;
                          onManualEndpointsChange(updated);
                        }}
                      />
                      Auth Token
                    </label>
                  </div>

                  <div className="md:col-span-1 flex justify-end">
                    <button
                      type="button"
                      onClick={() => onManualEndpointsChange(manualEndpoints.filter((_, i) => i !== idx))}
                      className="text-slate-500 hover:text-rose-400 p-1"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>
              ))}
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={onManualSubmit}
                disabled={parseLoading || manualEndpoints.length === 0}
                className="flex items-center gap-2 rounded-xl bg-blue-600 px-5 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50 transition"
              >
                <Sparkles size={14} /> Generate Synthetic Specification & Discover
              </button>
            </div>
          </div>
        )}

        {parseError && (
          <div className="rounded-xl border border-rose-900/60 bg-rose-950/30 p-3 text-xs text-rose-300 flex items-start gap-2">
            <AlertCircle size={16} className="shrink-0 mt-0.5 text-rose-400" />
            <span>{parseError}</span>
          </div>
        )}
      </div>

      {/* Discovered Endpoints & Schema Inventory */}
      {specSummary && (
        <div className="space-y-4">
          {/* Metadata Banner */}
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900 p-4">
            <div className="flex items-center gap-3">
              <span className="px-2.5 py-1 text-xs font-bold font-mono rounded bg-blue-950 border border-blue-800 text-blue-300">
                OpenAPI {specSummary.openapiVersion}
              </span>
              <div>
                <h3 className="text-sm font-bold text-white flex items-center gap-2">
                  {specSummary.title} v{specSummary.version}
                  <OriginBadge origin={apiInventory?.mode === "manual" ? "MANUAL" : "AUTO_GENERATED"} />
                </h3>
                <p className="text-xs text-slate-400">
                  {specSummary.totalPaths} paths · {specSummary.totalOperations} operations documented
                  {specSummary.securitySchemes && Object.keys(specSummary.securitySchemes).length > 0 && (
                    <span> · Auth: [{Object.keys(specSummary.securitySchemes).join(", ")}]</span>
                  )}
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={onNavigateToContract}
              className="flex items-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 px-4 py-2 text-xs font-semibold text-white transition shadow-lg shadow-emerald-600/20"
            >
              Configure & Run Contract Tests <ChevronRight size={14} />
            </button>
          </div>

          {/* Search & Method Filter Bar */}
          <div className="flex flex-col sm:flex-row items-center justify-between gap-3">
            <div className="flex items-center gap-1.5 bg-slate-900 p-1 rounded-xl border border-slate-800 w-full sm:w-auto">
              {["ALL", "GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setMethodFilter(m)}
                  className={`px-2.5 py-1 rounded-lg text-xs font-mono font-medium transition ${
                    methodFilter === m ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white"
                  }`}
                >
                  {m}
                </button>
              ))}
            </div>

            <div className="flex items-center bg-slate-900 border border-slate-800 rounded-xl px-3 py-1.5 w-full sm:w-64">
              <Search size={14} className="text-slate-500 mr-2 shrink-0" />
              <input
                type="text"
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
                placeholder="Search endpoints..."
                className="bg-transparent text-xs text-white focus:outline-none w-full"
              />
            </div>
          </div>

          {/* Endpoints Inventory Table & Schema Drawer */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 space-y-2">
              <div className="max-h-[580px] overflow-y-auto space-y-2 pr-1">
                {filteredOperations.map((op) => (
                  <div
                    key={op.operationId}
                    onClick={() => setSelectedOperation(op)}
                    className={`cursor-pointer rounded-xl border p-3.5 transition flex items-center justify-between gap-3 ${
                      selectedOperation?.operationId === op.operationId
                        ? "border-blue-500 bg-blue-950/20"
                        : "border-slate-800 bg-slate-900 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <MethodBadge method={op.method} />
                      <div className="min-w-0">
                        <p className="text-xs font-semibold text-white truncate">{op.summary}</p>
                        <p className="text-[11px] text-slate-400 font-mono truncate">{op.path}</p>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      {op.security && op.security.length > 0 && (
                        <span className="p-1 rounded bg-purple-950 text-purple-300 border border-purple-800" title="Authentication Scheme Required">
                          <Lock size={12} />
                        </span>
                      )}
                      <span className="text-[10px] font-mono text-slate-500">
                        {Object.keys(op.responses).join(", ")}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Operation Schema Detail Inspector */}
            <div className="lg:col-span-5">
              {selectedOperation ? (
                <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5 space-y-4 text-xs">
                  <div className="pb-3 border-b border-slate-800">
                    <div className="flex items-center gap-2">
                      <MethodBadge method={selectedOperation.method} />
                      <span className="font-mono font-bold text-white text-sm">{selectedOperation.path}</span>
                    </div>
                    <p className="text-slate-400 text-xs mt-1">{selectedOperation.summary}</p>
                    <p className="text-[10px] font-mono text-slate-500 mt-0.5">operationId: {selectedOperation.operationId}</p>
                  </div>

                  {/* Parameters */}
                  {selectedOperation.parameters.length > 0 && (
                    <div className="space-y-1.5">
                      <h4 className="font-semibold text-slate-300 uppercase tracking-wider text-[10px]">
                        Parameters ({selectedOperation.parameters.length})
                      </h4>
                      <div className="space-y-1">
                        {selectedOperation.parameters.map((p, i) => (
                          <div key={i} className="p-2 rounded-lg border border-slate-800 bg-slate-950 flex items-center justify-between font-mono text-[11px]">
                            <span>
                              <span className="text-blue-300 font-bold">{p.name}</span>{" "}
                              <span className="text-slate-500">in {p.in}</span>
                            </span>
                            <span className={p.required ? "text-amber-400 font-bold" : "text-slate-500"}>
                              {p.required ? "required" : "optional"}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Request Body Schema */}
                  {selectedOperation.requestBody && (
                    <div className="space-y-1.5">
                      <h4 className="font-semibold text-slate-300 uppercase tracking-wider text-[10px]">
                        Request Body Schema
                      </h4>
                      <pre className="p-2.5 rounded-xl border border-slate-800 bg-slate-950 font-mono text-[11px] text-slate-300 overflow-x-auto max-h-44">
                        {JSON.stringify(selectedOperation.requestBody.schema || selectedOperation.requestBody.sampleBody, null, 2)}
                      </pre>
                    </div>
                  )}

                  {/* Documented Responses */}
                  <div className="space-y-1.5">
                    <h4 className="font-semibold text-slate-300 uppercase tracking-wider text-[10px]">
                      Documented Responses
                    </h4>
                    <div className="space-y-1">
                      {Object.entries(selectedOperation.responses).map(([code, res]) => (
                        <div key={code} className="p-2 rounded-lg border border-slate-800 bg-slate-950 flex items-center justify-between">
                          <span className="font-mono font-bold text-emerald-400">HTTP {code}</span>
                          <span className="text-slate-400 text-[11px] truncate max-w-xs">{res.description || "OK"}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-12 text-center text-slate-500">
                  <FileCode2 size={36} className="mx-auto mb-2 opacity-40" />
                  <p className="text-xs font-medium">Select an operation to inspect documented parameters & schemas</p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
