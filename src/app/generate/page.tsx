"use client";

import { useState, useEffect, useCallback } from "react";
import { useRouter } from "next/navigation";
import {
  Code2,
  Loader2,
  Copy,
  Check,
  CheckCircle2,
  AlertCircle,
  Download,
  FileCode2,
  BookOpen,
  RotateCcw,
  Sparkles,
  ExternalLink,
  Layers,
  Terminal,
  Info,
  FolderTree,
} from "lucide-react";
import type { OpenApiSpec } from "@/lib/codegen/openapi";
import type { ApiDefinition } from "@/lib/ai/provider";
import type {
  AIProviderConfig,
  GenerationMode,
  GenerationTransparencyReport,
} from "@/lib/ai/types";
import { DEFAULT_OLLAMA_CONFIG } from "@/lib/ai/types";
import AIProviderConfigPanel from "@/app/components/AIProviderConfigPanel";
import GenerationTransparencyCard from "@/app/components/GenerationTransparencyCard";

// ── Types ─────────────────────────────────────────────────────────────────────

type Status = "idle" | "sending" | "success" | "error";
type OutputTab = "overview" | "endpoints" | "openapi" | "code" | "details";

interface BuildResult {
  definition: ApiDefinition;
  openApiSpec: OpenApiSpec;
  filePreviews: Record<string, string>;
  zipBase64: string;
  provider: string;
  model?: string;
  transparency?: GenerationTransparencyReport;
}

const EXAMPLE_PROMPTS = [
  {
    id: "students",
    label: "Student Management",
    prompt:
      "Create a Student Management REST API with full CRUD operations. Each student has an id, name, email, age, department, and enrolled status. Support listing, creating, reading, updating, and deleting students.",
  },
  {
    id: "tasks",
    label: "Task Tracker",
    prompt:
      "Design a Task Management API with projects and tasks. Projects have id, name, and description. Tasks have id, title, priority, status, dueDate, and completed flag with full CRUD operations.",
  },
  {
    id: "library",
    label: "Library Catalog",
    prompt:
      "Create a Library Catalog API managing books and borrowers. Books have id, title, author, isbn, publishedYear, and available boolean. Borrowers have id, fullName, email, and active status.",
  },
  {
    id: "orders",
    label: "E-Commerce Orders",
    prompt:
      "Build an E-Commerce API for products and customer orders. Products have id, sku, name, price, and stockCount. Orders have id, customerEmail, totalAmount, and status with CRUD endpoints.",
  },
];

const PIPELINE_STAGES = [
  "Requirement analysis",
  "AI processing",
  "API definition generation",
  "Schema validation",
  "OpenAPI generation",
  "Backend generation",
  "Project packaging",
];

const METHOD_COLORS: Record<string, string> = {
  GET: "bg-[#22D3EE]/15 text-[#22D3EE] border-[#22D3EE]/30",
  POST: "bg-[#22C55E]/15 text-[#22C55E] border-[#22C55E]/30",
  PUT: "bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30",
  PATCH: "bg-[#6366F1]/20 text-[#A5B4FC] border-[#6366F1]/40",
  DELETE: "bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30",
};

// ── Reusable UI Helpers ───────────────────────────────────────────────────────

function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      /* clipboard unavailable */
    }
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="inline-flex items-center gap-1.5 rounded-lg border border-[#263247] bg-[#182235] px-3 py-1.5 text-xs font-medium text-[#F8FAFC] hover:border-[#6366F1]/60 transition-colors"
    >
      {copied ? <Check size={13} className="text-[#22C55E]" /> : <Copy size={13} className="text-[#94A3B8]" />}
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}

function CodeBlock({
  code,
  language = "json",
  maxHeight = "480px",
}: {
  code: string;
  language?: string;
  maxHeight?: string;
}) {
  return (
    <pre
      className="overflow-auto rounded-xl border border-[#263247] bg-[#090D18] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]"
      style={{ maxHeight }}
    >
      <code data-language={language}>{code}</code>
    </pre>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────

export default function GeneratePage() {
  const router = useRouter();
  const [requirements, setRequirements] = useState("");
  const [aiConfig, setAiConfig] = useState<AIProviderConfig>({ ...DEFAULT_OLLAMA_CONFIG });
  const [genMode, setGenMode] = useState<GenerationMode>("ai");
  const [status, setStatus] = useState<Status>("idle");
  const [activeStageIdx, setActiveStageIdx] = useState<number>(0);
  const [result, setResult] = useState<BuildResult | null>(null);
  const [error, setError] = useState("");
  const [activeTab, setActiveTab] = useState<OutputTab>("overview");
  const [selectedFile, setSelectedFile] = useState<string | null>(null);

  const loading = status === "sending";

  const handleAiConfigChange = useCallback((cfg: AIProviderConfig, m: GenerationMode) => {
    setAiConfig(cfg);
    setGenMode(m);
  }, []);

  // Track real in-flight execution step indicator up to AI processing stage cleanly
  useEffect(() => {
    if (!loading) return;
    setActiveStageIdx(0);
    const t1 = setTimeout(() => setActiveStageIdx(1), 400);
    return () => {
      clearTimeout(t1);
    };
  }, [loading]);

  async function handleGenerate() {
    if (loading) return;

    if (requirements.trim().length < 10) {
      setError("Please enter at least 10 characters describing your API requirements.");
      setStatus("error");
      return;
    }

    setStatus("sending");
    setError("");
    setResult(null);
    setActiveTab("overview");
    setSelectedFile(null);

    try {
      const response = await fetch("/api/build", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          requirements: requirements.trim(),
          provider: aiConfig.provider,
          mode: genMode,
          aiConfig,
        }),
      });

      const data = await response.json();

      if (!response.ok || data.success !== true) {
        throw new Error(data.error || `Request failed with status ${response.status}`);
      }

      setResult(data as BuildResult);
      setActiveStageIdx(PIPELINE_STAGES.length - 1);
      setStatus("success");

      const firstFile = Object.keys(data.filePreviews ?? {})[0] ?? null;
      setSelectedFile(firstFile);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "An unexpected error occurred during API generation."
      );
      setStatus("error");
    }
  }

  function handleReset() {
    if (loading) return;
    setRequirements("");
    setStatus("idle");
    setError("");
    setResult(null);
    setSelectedFile(null);
    setActiveTab("overview");
  }

  function handleDownload() {
    if (!result) return;

    const bytes = Uint8Array.from(atob(result.zipBase64), (c) => c.charCodeAt(0));
    const blob = new Blob([bytes], { type: "application/zip" });
    const url = URL.createObjectURL(blob);
    const slug = result.definition.name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
    const link = document.createElement("a");
    link.href = url;
    link.download = `${slug || "spec-to-code-api"}.zip`;
    link.click();
    URL.revokeObjectURL(url);
  }

  function handleOpenInTester() {
    if (!result) return;
    if (typeof window !== "undefined") {
      sessionStorage.setItem("apiforge_imported_spec", JSON.stringify(result.openApiSpec, null, 2));
    }
    router.push("/audit");
  }

  // Derive flattened endpoint rows from generated OpenAPI paths
  const endpointRows: Array<{
    method: string;
    path: string;
    summary: string;
    operationId: string;
  }> = [];
  if (result?.openApiSpec?.paths) {
    for (const [pathKey, methodsObj] of Object.entries(result.openApiSpec.paths)) {
      if (!methodsObj || typeof methodsObj !== "object") continue;
      for (const [methodKey, opData] of Object.entries(methodsObj as Record<string, any>)) {
        const upper = methodKey.toUpperCase();
        if (["GET", "POST", "PUT", "PATCH", "DELETE"].includes(upper)) {
          endpointRows.push({
            method: upper,
            path: pathKey,
            summary: opData?.summary || opData?.description || `${upper} ${pathKey}`,
            operationId: opData?.operationId || `${methodKey}_${pathKey}`,
          });
        }
      }
    }
  }

  const fileList = result ? Object.keys(result.filePreviews) : [];

  return (
    <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-8 space-y-6">
      {/* ── Workspace Header ── */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#263247] pb-6">
        <div className="space-y-1.5">
          <div className="inline-flex items-center gap-2 rounded-full border border-[#263247] bg-[#111827] px-3 py-1 text-xs font-medium text-[#22D3EE]">
            <Code2 size={13} className="text-[#6366F1]" />
            <span>Module 01 · Spec to Code AI</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-[#F8FAFC]">
            API Generator
          </h1>
          <p className="text-sm text-[#94A3B8] max-w-2xl">
            Convert natural language requirements into validated OpenAPI 3.1 specifications and downloadable Express.js backend applications.
          </p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          {result && (
            <>
              <button
                type="button"
                onClick={handleOpenInTester}
                className="inline-flex items-center gap-2 rounded-lg border border-[#263247] bg-[#111827] hover:bg-[#182235] px-3.5 py-2 text-xs font-semibold text-[#F8FAFC] transition-colors"
              >
                <ExternalLink size={14} className="text-[#22D3EE]" />
                <span>Open in API Tester</span>
              </button>
              <button
                type="button"
                onClick={handleDownload}
                className="inline-flex items-center gap-2 rounded-lg bg-[#22C55E] hover:bg-[#16A34A] px-4 py-2 text-xs font-semibold text-[#090D18] transition-colors"
              >
                <Download size={14} />
                <span>Download ZIP</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* ── Two-Column Developer Workspace ── */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* LEFT COLUMN: Generation Workspace */}
        <div className="lg:col-span-5 space-y-5">
          <div className="rounded-xl border border-[#263247] bg-[#111827] p-5 space-y-5">
            {/* Example Prompts */}
            <div>
              <span className="block text-xs font-semibold uppercase tracking-wider text-[#94A3B8] mb-2">
                Example Prompts
              </span>
              <div className="flex flex-wrap gap-1.5">
                {EXAMPLE_PROMPTS.map((ex) => (
                  <button
                    key={ex.id}
                    type="button"
                    disabled={loading}
                    onClick={() => setRequirements(ex.prompt)}
                    className="rounded-lg border border-[#263247] bg-[#090D18] hover:border-[#6366F1]/60 hover:bg-[#182235] px-2.5 py-1.5 text-xs font-medium text-[#94A3B8] hover:text-[#F8FAFC] transition-colors disabled:opacity-50"
                  >
                    {ex.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Requirements Editor */}
            <div>
              <div className="flex items-center justify-between mb-2">
                <label htmlFor="requirements" className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8]">
                  Natural Language Requirements
                </label>
                <span className="font-mono text-[11px] text-[#94A3B8]">
                  {requirements.length} / 5000
                </span>
              </div>
              <textarea
                id="requirements"
                value={requirements}
                onChange={(e) => setRequirements(e.target.value)}
                disabled={loading}
                rows={7}
                placeholder={
                  "Describe your REST API resources, fields, and operations...\n\nExample: Create a Student Management REST API with CRUD operations. Each student has an id, name, email, age, and enrolled status."
                }
                className="w-full rounded-xl border border-[#263247] bg-[#090D18] p-3.5 font-mono text-xs sm:text-sm text-[#F8FAFC] placeholder-[#94A3B8]/50 focus:border-[#6366F1] focus:outline-none resize-y"
              />
            </div>

            {/* Simplified Shared AI Provider Config (Ollama Model / API) */}
            <AIProviderConfigPanel onConfigChange={handleAiConfigChange} disabled={loading} compact />

            {/* Action Buttons */}
            <div className="flex items-center gap-3 pt-1">
              <button
                type="button"
                onClick={handleGenerate}
                disabled={loading}
                className="flex-1 inline-flex items-center justify-center gap-2 rounded-xl bg-[#6366F1] hover:bg-[#5558E6] px-5 py-3 text-sm font-semibold text-white transition-colors disabled:opacity-60 disabled:cursor-not-allowed"
              >
                {loading ? (
                  <>
                    <Loader2 size={16} className="animate-spin" />
                    <span>Generating API...</span>
                  </>
                ) : (
                  <>
                    <Sparkles size={16} />
                    <span>Generate API</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={handleReset}
                disabled={loading}
                title="Clear requirements and output"
                className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-[#263247] bg-[#182235] hover:border-[#94A3B8]/50 px-4 py-3 text-xs font-semibold text-[#94A3B8] hover:text-[#F8FAFC] transition-colors disabled:opacity-50"
              >
                <RotateCcw size={14} />
                <span>Reset</span>
              </button>
            </div>

            {/* Real Execution Stage Progress */}
            {(loading || status === "success" || status === "error") && (
              <div className="rounded-xl border border-[#263247] bg-[#090D18] p-4 space-y-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-[#F8FAFC]">Execution Pipeline</span>
                  <span className="font-mono text-[11px] text-[#94A3B8]">
                    {status === "success"
                      ? "Completed"
                      : status === "error"
                      ? "Failed"
                      : `Running (${aiConfig.provider === "ollama" ? `Ollama · ${aiConfig.model}` : `API · ${aiConfig.model}`})`}
                  </span>
                </div>
                <div className="space-y-1.5">
                  {PIPELINE_STAGES.map((stageLabel, idx) => {
                    const isDone = status === "success" || (loading && idx < activeStageIdx);
                    const isCurrent = loading && idx === activeStageIdx;
                    const isFailed = status === "error" && idx === activeStageIdx;

                    return (
                      <div key={stageLabel} className="flex items-center gap-2.5 text-xs">
                        {isDone ? (
                          <CheckCircle2 size={14} className="text-[#22C55E] shrink-0" />
                        ) : isCurrent ? (
                          <Loader2 size={14} className="animate-spin text-[#22D3EE] shrink-0" />
                        ) : isFailed ? (
                          <AlertCircle size={14} className="text-[#EF4444] shrink-0" />
                        ) : (
                          <span className="h-3.5 w-3.5 rounded-full border border-[#263247] shrink-0" />
                        )}
                        <span
                          className={
                            isDone
                              ? "text-[#F8FAFC]"
                              : isCurrent
                              ? "text-[#22D3EE] font-medium"
                              : isFailed
                              ? "text-[#EF4444]"
                              : "text-[#94A3B8]/60"
                          }
                        >
                          {stageLabel}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Actionable Error Alert */}
            {status === "error" && error && (
              <div
                role="alert"
                className="flex items-start gap-2.5 rounded-xl border border-[#EF4444]/40 bg-[#EF4444]/10 p-4 text-xs text-[#EF4444]"
              >
                <AlertCircle size={16} className="shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <p className="font-semibold">Generation Failed</p>
                  <p className="leading-relaxed text-[#F8FAFC]/90">{error}</p>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* RIGHT COLUMN: Generated Output Workspace */}
        <div className="lg:col-span-7 min-w-0">
          {loading ? (
            /* Skeleton Loading State */
            <div className="rounded-xl border border-[#263247] bg-[#111827] p-6 space-y-5">
              <div className="flex items-center justify-between">
                <div className="space-y-2">
                  <div className="h-5 w-48 rounded bg-[#182235] animate-pulse" />
                  <div className="h-3.5 w-72 rounded bg-[#182235] animate-pulse" />
                </div>
                <div className="h-8 w-28 rounded-lg bg-[#182235] animate-pulse" />
              </div>
              <div className="grid grid-cols-3 gap-3">
                <div className="h-20 rounded-xl bg-[#090D18] border border-[#263247] animate-pulse" />
                <div className="h-20 rounded-xl bg-[#090D18] border border-[#263247] animate-pulse" />
                <div className="h-20 rounded-xl bg-[#090D18] border border-[#263247] animate-pulse" />
              </div>
              <div className="h-64 rounded-xl bg-[#090D18] border border-[#263247] animate-pulse" />
              <p className="text-xs text-[#94A3B8] text-center">
                Synthesizing OpenAPI specification and Express.js backend via{" "}
                <span className="font-mono text-[#22D3EE]">{aiConfig.model}</span>...
              </p>
            </div>
          ) : !result ? (
            /* Clear Empty State */
            <div className="rounded-xl border border-dashed border-[#263247] bg-[#111827]/60 p-10 text-center space-y-4">
              <div className="mx-auto inline-flex rounded-xl border border-[#263247] bg-[#182235] p-3.5 text-[#22D3EE]">
                <Terminal size={26} />
              </div>
              <div className="space-y-1.5 max-w-md mx-auto">
                <h2 className="text-base font-semibold text-[#F8FAFC]">
                  Ready to Synthesize Your API
                </h2>
                <p className="text-xs leading-relaxed text-[#94A3B8]">
                  Enter natural language API requirements on the left, confirm your Ollama Model or API connection, and click{" "}
                  <span className="text-[#F8FAFC] font-medium">Generate API</span>.
                </p>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-4 text-left max-w-lg mx-auto">
                {[
                  { title: "Endpoints & Models", desc: "Typed fields & CRUD paths" },
                  { title: "OpenAPI 3.1 Spec", desc: "Ready for API Tester audit" },
                  { title: "Express.js ZIP", desc: "Runnable Node backend" },
                ].map((item) => (
                  <div
                    key={item.title}
                    className="rounded-lg border border-[#263247] bg-[#090D18] p-3"
                  >
                    <p className="text-xs font-semibold text-[#F8FAFC]">{item.title}</p>
                    <p className="text-[11px] text-[#94A3B8] mt-0.5">{item.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            /* Generated Output Tabs & Panels */
            <div className="rounded-xl border border-[#263247] bg-[#111827] overflow-hidden">
              {/* Output Header Bar */}
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#263247] bg-[#182235]/60 px-5 py-4">
                <div>
                  <div className="flex items-center gap-2.5 flex-wrap">
                    <h2 className="text-base font-bold text-[#F8FAFC]">{result.definition.name}</h2>
                    <span className="rounded-full border border-[#22C55E]/30 bg-[#22C55E]/15 px-2.5 py-0.5 text-[10px] font-semibold text-[#22C55E]">
                      GENERATED
                    </span>
                  </div>
                  <p className="text-xs text-[#94A3B8] mt-0.5">{result.definition.description}</p>
                </div>

                <div className="flex items-center gap-2 font-mono text-[11px] text-[#94A3B8]">
                  <span className="rounded-md border border-[#263247] bg-[#090D18] px-2.5 py-1">
                    {result.definition.resources.length} resources
                  </span>
                  <span className="rounded-md border border-[#263247] bg-[#090D18] px-2.5 py-1">
                    {endpointRows.length} endpoints
                  </span>
                  <span className="rounded-md border border-[#263247] bg-[#090D18] px-2.5 py-1">
                    {fileList.length} files
                  </span>
                </div>
              </div>

              {/* Navigation Tabs */}
              <div className="flex items-center gap-1 border-b border-[#263247] px-4 pt-2 overflow-x-auto">
                {(
                  [
                    { id: "overview", label: "Overview", icon: BookOpen },
                    { id: "endpoints", label: "API Endpoints", icon: Layers },
                    { id: "openapi", label: "OpenAPI Specification", icon: FileCode2 },
                    { id: "code", label: "Generated Code", icon: FolderTree },
                    { id: "details", label: "Generation Details", icon: Info },
                  ] as { id: OutputTab; label: string; icon: typeof BookOpen }[]
                ).map(({ id, label, icon: Icon }) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setActiveTab(id)}
                    className={`inline-flex items-center gap-1.5 px-3.5 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
                      activeTab === id
                        ? "border-[#6366F1] text-[#F8FAFC]"
                        : "border-transparent text-[#94A3B8] hover:text-[#F8FAFC]"
                    }`}
                  >
                    <Icon size={14} className={activeTab === id ? "text-[#22D3EE]" : ""} />
                    <span>{label}</span>
                  </button>
                ))}
              </div>

              {/* Tab 1: Overview */}
              {activeTab === "overview" && (
                <div className="p-5 space-y-5">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                    {result.definition.resources.map((res) => (
                      <div
                        key={res.name}
                        className="rounded-xl border border-[#263247] bg-[#090D18] p-4 space-y-3"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-sm font-semibold text-[#22D3EE]">
                            /{res.name}
                          </span>
                          <span className="text-[11px] font-mono text-[#94A3B8]">
                            {res.operations.length} ops
                          </span>
                        </div>
                        <div className="space-y-1 border-t border-[#263247] pt-2.5">
                          {res.fields.map((f) => (
                            <div key={f.name} className="flex items-center justify-between text-xs font-mono">
                              <span className="text-[#F8FAFC]">
                                {f.name}
                                {f.required && <span className="text-[#EF4444]">*</span>}
                              </span>
                              <span className="text-[#94A3B8]">{f.type}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* Quick Run Guide */}
                  <div className="rounded-xl border border-[#263247] bg-[#090D18] p-4 space-y-3">
                    <div className="flex items-center justify-between">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-[#F8FAFC]">
                        Run Generated Express.js Backend Locally
                      </h3>
                      <CopyButton text={"npm install\nnpm start"} label="Copy Commands" />
                    </div>
                    <pre className="rounded-lg border border-[#263247] bg-[#111827] p-3 font-mono text-xs text-[#22D3EE] overflow-x-auto">
                      <code>{"# Extract downloaded ZIP archive, then:\nnpm install\nnpm start\n# Server listens on http://localhost:3001"}</code>
                    </pre>
                    <p className="text-[11px] text-[#F59E0B] flex items-center gap-1.5">
                      <AlertCircle size={13} className="shrink-0" />
                      Note: Standard API Generator uses an in-memory array store; use Full-Stack Generator for persistent SQLite storage.
                    </p>
                  </div>
                </div>
              )}

              {/* Tab 2: API Endpoints */}
              {activeTab === "endpoints" && (
                <div className="p-5 space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-[#F8FAFC]">
                      Generated REST Operations ({endpointRows.length})
                    </h3>
                    <button
                      type="button"
                      onClick={handleOpenInTester}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-[#22D3EE] hover:underline"
                    >
                      <ExternalLink size={13} />
                      Audit endpoints in API Tester
                    </button>
                  </div>

                  <div className="overflow-x-auto rounded-xl border border-[#263247]">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-[#090D18] text-[11px] font-mono uppercase text-[#94A3B8] border-b border-[#263247]">
                        <tr>
                          <th className="px-4 py-2.5">Method</th>
                          <th className="px-4 py-2.5">Path</th>
                          <th className="px-4 py-2.5">Operation ID</th>
                          <th className="px-4 py-2.5">Summary</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#263247]/70 bg-[#111827]">
                        {endpointRows.map((ep, idx) => (
                          <tr key={`${ep.method}-${ep.path}-${idx}`} className="hover:bg-[#182235]/50">
                            <td className="px-4 py-2.5">
                              <span
                                className={`inline-block rounded border px-2 py-0.5 font-mono text-[10px] font-bold ${
                                  METHOD_COLORS[ep.method] || "bg-[#182235] text-[#F8FAFC] border-[#263247]"
                                }`}
                              >
                                {ep.method}
                              </span>
                            </td>
                            <td className="px-4 py-2.5 font-mono text-[#F8FAFC] whitespace-nowrap">
                              {ep.path}
                            </td>
                            <td className="px-4 py-2.5 font-mono text-[#94A3B8] whitespace-nowrap">
                              {ep.operationId}
                            </td>
                            <td className="px-4 py-2.5 text-[#94A3B8]">{ep.summary}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Tab 3: OpenAPI Specification */}
              {activeTab === "openapi" && (
                <div className="p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-xs font-mono text-[#94A3B8]">
                      <span>OpenAPI {result.openApiSpec.openapi}</span>
                      <span>·</span>
                      <span>{Object.keys(result.openApiSpec.paths).length} paths</span>
                      <span>·</span>
                      <span>{Object.keys(result.openApiSpec.components.schemas).length} schemas</span>
                    </div>
                    <CopyButton
                      text={JSON.stringify(result.openApiSpec, null, 2)}
                      label="Copy OpenAPI JSON"
                    />
                  </div>
                  <CodeBlock
                    code={JSON.stringify(result.openApiSpec, null, 2)}
                    language="json"
                    maxHeight="520px"
                  />
                </div>
              )}

              {/* Tab 4: Generated Code */}
              {activeTab === "code" && (
                <div className="grid grid-cols-1 md:grid-cols-12 min-h-[460px]">
                  <div className="md:col-span-4 border-b md:border-b-0 md:border-r border-[#263247] bg-[#090D18]/60 p-3 space-y-1 max-h-[520px] overflow-y-auto">
                    <span className="block px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                      Project Files ({fileList.length})
                    </span>
                    {fileList.map((file) => (
                      <button
                        key={file}
                        type="button"
                        onClick={() => setSelectedFile(file)}
                        className={`w-full text-left rounded-lg px-2.5 py-2 text-xs font-mono truncate transition-colors ${
                          selectedFile === file
                            ? "bg-[#6366F1] text-white"
                            : "text-[#94A3B8] hover:bg-[#182235] hover:text-[#F8FAFC]"
                        }`}
                        title={file}
                      >
                        {file}
                      </button>
                    ))}
                  </div>

                  <div className="md:col-span-8 p-5 space-y-3 min-w-0">
                    {selectedFile ? (
                      <>
                        <div className="flex items-center justify-between gap-3">
                          <span className="text-xs font-mono text-[#22D3EE] truncate">
                            {selectedFile}
                          </span>
                          <CopyButton
                            text={result.filePreviews[selectedFile] ?? ""}
                            label="Copy File"
                          />
                        </div>
                        <CodeBlock
                          code={result.filePreviews[selectedFile] ?? ""}
                          language={
                            selectedFile.endsWith(".json")
                              ? "json"
                              : selectedFile.endsWith(".md")
                              ? "markdown"
                              : "javascript"
                          }
                          maxHeight="460px"
                        />
                      </>
                    ) : (
                      <p className="text-xs text-[#94A3B8]">Select a file from the left tree.</p>
                    )}
                  </div>
                </div>
              )}

              {/* Tab 5: Generation Details */}
              {activeTab === "details" && (
                <div className="p-5 space-y-5">
                  <GenerationTransparencyCard report={result.transparency} />

                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8]">
                        Validated API Definition JSON
                      </h3>
                      <CopyButton
                        text={JSON.stringify(result.definition, null, 2)}
                        label="Copy Definition"
                      />
                    </div>
                    <CodeBlock
                      code={JSON.stringify(result.definition, null, 2)}
                      language="json"
                      maxHeight="360px"
                    />
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
