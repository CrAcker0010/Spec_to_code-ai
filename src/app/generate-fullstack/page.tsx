"use client";

import { useState, useEffect, useCallback } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Layers,
  Code2,
  Loader2,
  Copy,
  Check,
  CheckCircle2,
  XCircle,
  AlertCircle,
  Download,
  FileCode2,
  ExternalLink,
  Database,
  ShieldCheck,
  PlayCircle,
  Server,
  Monitor,
  Tablet,
  Smartphone,
  BookOpen,
  Package,
  Wallet,
  Radio,
  MinusCircle,
  RotateCcw,
  FileText,
  Sparkles,
} from "lucide-react";
import type { FullStackDefinition } from "@/lib/fullstack/types";
import type { VerificationReport } from "@/lib/fullstack/verifier";
import type {
  AIProviderConfig,
  GenerationMode,
  GenerationTransparencyReport,
} from "@/lib/ai/types";
import { DEFAULT_OLLAMA_CONFIG } from "@/lib/ai/types";
import AIProviderConfigPanel from "@/app/components/AIProviderConfigPanel";
import GenerationTransparencyCard from "@/app/components/GenerationTransparencyCard";

// ── Types ─────────────────────────────────────────────────────────────────────

type ThemeColor = "blue" | "indigo" | "emerald" | "violet" | "cyan";
type StorageType = "sqlite" | "in-memory";
type StepStatus = "pending" | "processing" | "completed" | "failed" | "skipped";
type OutputTab =
  | "preview"
  | "frontend"
  | "backend"
  | "database"
  | "openapi"
  | "verification";
type PreviewViewport = "desktop" | "tablet" | "mobile";

interface BuildResult {
  success: boolean;
  definition: FullStackDefinition;
  filesCount: number;
  filePaths: string[];
  previews: Record<string, string>;
  zipBase64: string;
  verification: VerificationReport | null;
  transparency?: GenerationTransparencyReport;
}

const PRESETS = [
  {
    id: "library",
    title: "Library Management",
    icon: BookOpen,
    desc: "Books, authors, patrons, and loan tracking with real-time availability.",
    prompt:
      "A complete Library Management System to manage books, authors, members, and borrowings. Support creating and cataloging books with ISBN, title, author, category, published year, and available copies. Allow registering members with name, email, membership status, and join date. Provide borrowing records with borrow date, due date, return date, and active status. Support searching books by title or author and returning borrowed books.",
    appName: "LibraryApp",
    theme: "indigo" as ThemeColor,
  },
  {
    id: "inventory",
    title: "Inventory & Warehouse",
    icon: Package,
    desc: "Products, stock levels, warehouse bins, suppliers, and restock alerts.",
    prompt:
      "An Inventory and Warehouse Management application. Track products with SKU, name, unit price, quantity on hand, and reorder threshold. Organize products into categories and link them to suppliers. Provide warehouse locations with aisle, shelf, and capacity. Record stock adjustments and purchase orders with timestamps and operator notes.",
    appName: "StockOps",
    theme: "emerald" as ThemeColor,
  },
  {
    id: "expense",
    title: "Expense & Budget Tracker",
    icon: Wallet,
    desc: "Transactions, budget categories, expense analytics, and receipt logging.",
    prompt:
      "A personal and team Expense Tracker application. Manage expense entries with date, amount, vendor, description, payment method, and category. Manage budget allocations per category with monthly limits and alert thresholds. Support filtering expenses by date range and category, and tracking remaining budget.",
    appName: "LedgerFlow",
    theme: "cyan" as ThemeColor,
  },
  {
    id: "telemetry",
    title: "Fleet & Telemetry Monitor",
    icon: Radio,
    desc: "Asset tracking, sensor telemetry logs, geo coordinates, and status alerts.",
    prompt:
      "A Satellite Fleet and Telemetry Monitoring system. Manage aerospace vessels with callsign, orbital altitude, inclination, launch date, and operational status. Record incoming telemetry ping logs with battery voltage, thermal reading, latitude, longitude, and subsystem health flag. Provide alert generation for out-of-boundary sensor readings.",
    appName: "AeroTelemetry",
    theme: "blue" as ThemeColor,
  },
];

interface PipelineStepDef {
  id: string;
  label: string;
  isVerificationStep?: boolean;
}

const PIPELINE_STEPS: PipelineStepDef[] = [
  { id: "requirements", label: "Requirements Analysis" },
  { id: "backend_api", label: "Backend & SQLite Planning" },
  { id: "frontend_plan", label: "Frontend Architecture" },
  { id: "codegen", label: "Full-Stack Codegen" },
  { id: "packaging", label: "ZIP Project Packaging" },
  { id: "verify_build", label: "Build & API Verification", isVerificationStep: true },
  { id: "verify_e2e", label: "Persistence E2E Checks", isVerificationStep: true },
];

// ── Small Components ──────────────────────────────────────────────────────────

function CopyButton({ text, label = "Copy Code" }: { text: string; label?: string }) {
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
      {copied ? <Check size={12} className="text-[#22C55E]" /> : <Copy size={12} className="text-[#94A3B8]" />}
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}

function CodeBlock({ code, maxHeight = "480px" }: { code: string; maxHeight?: string }) {
  return (
    <pre
      className="overflow-auto rounded-xl border border-[#263247] bg-[#090D18] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]"
      style={{ maxHeight }}
    >
      <code>{code}</code>
    </pre>
  );
}

function StepStatusBadge({ status }: { status: StepStatus }) {
  switch (status) {
    case "completed":
      return (
        <span className="inline-flex items-center gap-1 text-[10px] font-mono font-semibold text-[#22C55E]">
          <CheckCircle2 size={12} />
          Completed
        </span>
      );
    case "processing":
      return (
        <span className="inline-flex items-center gap-1 text-[10px] font-mono font-semibold text-[#22D3EE]">
          <Loader2 size={12} className="animate-spin" />
          Processing
        </span>
      );
    case "failed":
      return (
        <span className="inline-flex items-center gap-1 text-[10px] font-mono font-semibold text-[#EF4444]">
          <XCircle size={12} />
          Failed
        </span>
      );
    case "skipped":
      return (
        <span className="inline-flex items-center gap-1 text-[10px] font-mono font-semibold text-[#F59E0B]">
          <MinusCircle size={12} />
          Skipped
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1 text-[10px] font-mono text-[#94A3B8]">
          Pending
        </span>
      );
  }
}

// ── Main Page ─────────────────────────────────────────────────────────────────

export default function GenerateFullStackPage() {
  const router = useRouter();
  const [requirements, setRequirements] = useState(PRESETS[0].prompt);
  const [appName, setAppName] = useState(PRESETS[0].appName);
  const [themeColor, setThemeColor] = useState<ThemeColor>(PRESETS[0].theme);
  const [storageType, setStorageType] = useState<StorageType>("sqlite");
  const [authEnabled, setAuthEnabled] = useState(false);
  const [aiConfig, setAiConfig] = useState<AIProviderConfig>({ ...DEFAULT_OLLAMA_CONFIG });
  const [genMode, setGenMode] = useState<GenerationMode>("ai");
  const [runVerification, setRunVerification] = useState(true);

  const [runState, setRunState] = useState<"idle" | "running" | "completed" | "failed">("idle");
  const [activeStepIdx, setActiveStepIdx] = useState<number>(-1);
  const [result, setResult] = useState<BuildResult | null>(null);
  const [error, setError] = useState("");
  const [activeTab, setActiveTab] = useState<OutputTab>("preview");

  // Simulated browser preview state
  const [previewViewport, setPreviewViewport] = useState<PreviewViewport>("desktop");
  const [previewEntity, setPreviewEntity] = useState<string>("");
  const [previewStore, setPreviewStore] = useState<Record<string, any[]>>({});
  const [previewSearch, setPreviewSearch] = useState("");
  const [previewModalOpen, setPreviewModalOpen] = useState(false);
  const [previewFormState, setPreviewFormState] = useState<Record<string, any>>({});
  const [previewToast, setPreviewToast] = useState<string | null>(null);

  // Code tree selection
  const [selectedFrontendFile, setSelectedFrontendFile] = useState<string | null>(null);
  const [selectedBackendFile, setSelectedBackendFile] = useState<string | null>(null);

  const isGenerating = runState === "running";

  const handleAiConfigChange = useCallback((cfg: AIProviderConfig, m: GenerationMode) => {
    setAiConfig(cfg);
    setGenMode(m);
  }, []);

  // Track real execution milestone without simulating final completion
  useEffect(() => {
    if (!isGenerating) return;
    setActiveStepIdx(0);
    const t1 = setTimeout(() => setActiveStepIdx(1), 600);
    const t2 = setTimeout(() => setActiveStepIdx(2), 1800);
    return () => {
      clearTimeout(t1);
      clearTimeout(t2);
    };
  }, [isGenerating]);

  const computeStepStatus = (step: PipelineStepDef, idx: number): StepStatus => {
    if (runState === "idle") return "pending";
    if (runState === "running") {
      if (idx < activeStepIdx) return "completed";
      if (idx === activeStepIdx) return "processing";
      return "pending";
    }
    if (runState === "failed") {
      if (idx < activeStepIdx) return "completed";
      if (idx === activeStepIdx) return "failed";
      return "pending";
    }
    // Completed runState: derive truth from backend response!
    if (step.isVerificationStep && (!runVerification || !result?.verification)) {
      return "skipped";
    }
    if (step.id === "verify_build" && result?.verification?.backendBuild.status === "FAILED") {
      return "failed";
    }
    if (step.id === "verify_e2e" && result?.verification?.e2eWorkflowTests.status === "FAILED") {
      return "failed";
    }
    return "completed";
  };

  const selectPreset = (preset: (typeof PRESETS)[0]) => {
    if (isGenerating) return;
    setRequirements(preset.prompt);
    setAppName(preset.appName);
    setThemeColor(preset.theme);
  };

  const handleReset = () => {
    if (isGenerating) return;
    setRequirements("");
    setAppName("");
    setRunState("idle");
    setActiveStepIdx(-1);
    setResult(null);
    setError("");
  };

  const handleGenerate = async () => {
    if (requirements.trim().length < 10) {
      setError("Please provide at least 10 characters of application requirements.");
      return;
    }

    setError("");
    setResult(null);
    setRunState("running");

    try {
      const response = await fetch("/api/build-fullstack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          requirements: requirements.trim(),
          provider: aiConfig.provider,
          mode: genMode,
          aiConfig,
          appName: appName.trim() || undefined,
          themeColor,
          storageType,
          authEnabled,
          runVerification,
        }),
      });

      const data = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.error || `Generation failed with status ${response.status}`);
      }

      setResult(data as BuildResult);
      setRunState("completed");
      setActiveTab("preview");

      // Populate simulated preview state from generated entities
      if (data.definition?.entities?.length > 0) {
        setPreviewEntity(data.definition.entities[0].name);
        const initMock: Record<string, any[]> = {};
        for (const ent of data.definition.entities) {
          const row: Record<string, any> = { [ent.identityField]: "rec-1" };
          for (const f of ent.fields) {
            if (f.isIdentity) continue;
            row[f.name] =
              f.type === "number" || f.type === "integer"
                ? 100
                : f.type === "boolean"
                ? true
                : `Sample ${f.label}`;
          }
          initMock[ent.name] = [row];
        }
        setPreviewStore(initMock);
      }

      const feFiles = (data.filePaths || []).filter((p: string) => p.startsWith("frontend/"));
      if (feFiles.length > 0) setSelectedFrontendFile(feFiles[0]);
      const beFiles = (data.filePaths || []).filter((p: string) => p.startsWith("backend/"));
      if (beFiles.length > 0) setSelectedBackendFile(beFiles[0]);
    } catch (err) {
      console.error(err);
      setError(err instanceof Error ? err.message : "An unexpected generation error occurred.");
      setRunState("failed");
    }
  };

  const handleDownload = () => {
    if (!result) return;
    const binary = atob(result.zipBase64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const blob = new Blob([bytes], { type: "application/zip" });
    const url = URL.createObjectURL(blob);
    const slug = result.definition.name.toLowerCase().replace(/[^a-z0-9]/g, "-");
    const a = document.createElement("a");
    a.href = url;
    a.download = `${slug || "spec-to-code"}-fullstack.zip`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleOpenInTester = () => {
    if (!result) return;
    const openApiFile = result.previews["openapi.json"] || "{}";
    if (typeof window !== "undefined") {
      sessionStorage.setItem("apiforge_imported_spec", openApiFile);
    }
    router.push("/audit");
  };

  const frontendFiles = result?.filePaths.filter((p) => p.startsWith("frontend/")) ?? [];
  const backendFiles =
    result?.filePaths.filter(
      (p) =>
        p.startsWith("backend/") ||
        p === "package.json" ||
        p === ".env.example" ||
        p === "README.md"
    ) ?? [];
  const schemaPreview =
    result?.previews["backend/src/database/schema.sql"] ||
    result?.previews["backend/src/database/db.js"] ||
    "";

  return (
    <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-8 space-y-6">
      {/* ── Workspace Header ── */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#263247] pb-6">
        <div className="space-y-1.5">
          <div className="inline-flex items-center gap-2 rounded-full border border-[#263247] bg-[#111827] px-3 py-1 text-xs font-medium text-[#22D3EE]">
            <Layers size={13} className="text-[#6366F1]" />
            <span>Module 02 · Spec to Code AI</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-[#F8FAFC]">
            Full-Stack Application Generator
          </h1>
          <p className="text-sm text-[#94A3B8] max-w-2xl">
            Synthesize complete applications with React 19 UI interfaces, Express.js APIs, persistent SQLite databases, and automated verification.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {result ? (
            <>
              <button
                type="button"
                onClick={() => setActiveTab("verification")}
                className="inline-flex items-center gap-2 rounded-lg border border-[#263247] bg-[#111827] hover:bg-[#182235] px-3.5 py-2 text-xs font-semibold text-[#F8FAFC] transition-colors"
              >
                <ShieldCheck size={14} className="text-[#22C55E]" />
                <span>View Verification Report</span>
              </button>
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
                <span>Download Full-Stack Project</span>
              </button>
            </>
          ) : (
            <Link
              href="/audit"
              className="inline-flex items-center gap-2 rounded-lg border border-[#263247] bg-[#111827] hover:bg-[#182235] px-3.5 py-2 text-xs font-semibold text-[#94A3B8] hover:text-[#F8FAFC] transition-colors"
            >
              <ExternalLink size={14} className="text-[#22D3EE]" />
              <span>Open API Tester</span>
            </Link>
          )}
        </div>
      </div>

      {/* ── Input & Configuration Workspace ── */}
      <div className="rounded-xl border border-[#263247] bg-[#111827] p-5 sm:p-6 space-y-6">
        {/* Example Prompts */}
        <div>
          <span className="block text-xs font-semibold uppercase tracking-wider text-[#94A3B8] mb-2.5">
            Example Application Prompts
          </span>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {PRESETS.map((preset) => {
              const Icon = preset.icon;
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => selectPreset(preset)}
                  disabled={isGenerating}
                  className="flex flex-col text-left p-3.5 rounded-xl border border-[#263247] bg-[#090D18]/80 hover:border-[#6366F1]/60 hover:bg-[#182235]/60 transition-colors disabled:opacity-50"
                >
                  <div className="flex items-center gap-2 text-xs font-semibold text-[#F8FAFC] mb-1">
                    <Icon size={14} className="text-[#22D3EE]" />
                    <span>{preset.title}</span>
                  </div>
                  <p className="text-[11px] text-[#94A3B8] line-clamp-2">{preset.desc}</p>
                </button>
              );
            })}
          </div>
        </div>

        {/* Requirements Textarea */}
        <div>
          <div className="flex items-center justify-between mb-2">
            <label htmlFor="req-input" className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8]">
              Application Requirements &amp; Domain Specifications
            </label>
            <span className="font-mono text-[11px] text-[#94A3B8]">
              {requirements.length} / 5000 chars
            </span>
          </div>
          <textarea
            id="req-input"
            rows={4}
            value={requirements}
            onChange={(e) => setRequirements(e.target.value)}
            disabled={isGenerating}
            placeholder="Describe entities, attributes, relationships, and workflows in natural language..."
            className="w-full rounded-xl border border-[#263247] bg-[#090D18] p-4 font-mono text-xs sm:text-sm text-[#F8FAFC] placeholder-[#94A3B8]/50 focus:border-[#6366F1] focus:outline-none resize-y"
          />
        </div>

        {/* App Options Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div>
            <label htmlFor="fs-app-name" className="block text-xs font-medium text-[#F8FAFC] mb-1.5">
              Application Name
            </label>
            <input
              id="fs-app-name"
              type="text"
              value={appName}
              onChange={(e) => setAppName(e.target.value)}
              disabled={isGenerating}
              placeholder="e.g. InventoryApp"
              className="w-full rounded-lg border border-[#263247] bg-[#090D18] px-3 py-2 text-xs font-mono text-[#F8FAFC] focus:border-[#6366F1] focus:outline-none"
            />
          </div>

          <div>
            <span className="block text-xs font-medium text-[#F8FAFC] mb-1.5">
              Generated App Theme Accent
            </span>
            <div className="flex items-center gap-2.5 pt-1">
              {(["indigo", "blue", "emerald", "violet", "cyan"] as ThemeColor[]).map((c) => {
                const colors: Record<ThemeColor, string> = {
                  indigo: "bg-indigo-500",
                  blue: "bg-blue-500",
                  emerald: "bg-emerald-500",
                  violet: "bg-violet-500",
                  cyan: "bg-cyan-500",
                };
                return (
                  <button
                    key={c}
                    type="button"
                    onClick={() => setThemeColor(c)}
                    disabled={isGenerating}
                    aria-label={`Select ${c} accent`}
                    className={`h-6 w-6 rounded-full ${colors[c]} transition-transform ${
                      themeColor === c
                        ? "ring-2 ring-[#F8FAFC] ring-offset-2 ring-offset-[#111827] scale-110"
                        : "opacity-60 hover:opacity-100"
                    }`}
                    title={c}
                  />
                );
              })}
            </div>
          </div>

          <div>
            <label htmlFor="fs-storage" className="block text-xs font-medium text-[#F8FAFC] mb-1.5">
              Storage Configuration
            </label>
            <select
              id="fs-storage"
              value={storageType}
              onChange={(e) => setStorageType(e.target.value as StorageType)}
              disabled={isGenerating}
              className="w-full rounded-lg border border-[#263247] bg-[#090D18] px-3 py-2 text-xs text-[#F8FAFC] focus:border-[#6366F1] focus:outline-none"
            >
              <option value="sqlite">SQLite Persistent Database</option>
              <option value="in-memory">In-Memory Volatile Store</option>
            </select>
          </div>

          <div>
            <label htmlFor="fs-auth" className="block text-xs font-medium text-[#F8FAFC] mb-1.5">
              Authentication &amp; RBAC
            </label>
            <select
              id="fs-auth"
              value={authEnabled ? "bearer" : "none"}
              onChange={(e) => setAuthEnabled(e.target.value === "bearer")}
              disabled={isGenerating}
              className="w-full rounded-lg border border-[#263247] bg-[#090D18] px-3 py-2 text-xs text-[#F8FAFC] focus:border-[#6366F1] focus:outline-none"
            >
              <option value="none">Public API (No Auth)</option>
              <option value="bearer">Bearer Auth &amp; Roles</option>
            </select>
          </div>
        </div>

        {/* Simplified Shared AI Config (Ollama Model / API) */}
        <AIProviderConfigPanel onConfigChange={handleAiConfigChange} disabled={isGenerating} />

        {/* Execute Row */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-2 border-t border-[#263247]">
          <label className="flex items-center gap-2.5 text-xs text-[#F8FAFC] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={runVerification}
              onChange={(e) => setRunVerification(e.target.checked)}
              disabled={isGenerating}
              className="rounded border-[#263247] bg-[#090D18] text-[#6366F1] focus:ring-0"
            />
            <span className="font-medium">Run Automated Runtime Verification</span>
            <span className="text-[#94A3B8]">
              (Backend build, contracts, security &amp; SQLite E2E)
            </span>
          </label>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={handleReset}
              disabled={isGenerating}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#263247] bg-[#182235] px-4 py-2.5 text-xs font-semibold text-[#94A3B8] hover:text-[#F8FAFC] transition-colors disabled:opacity-50"
            >
              <RotateCcw size={14} />
              <span>Reset</span>
            </button>

            <button
              type="button"
              onClick={handleGenerate}
              disabled={isGenerating}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#6366F1] hover:bg-[#5558E6] px-6 py-2.5 text-sm font-semibold text-white transition-colors disabled:opacity-60 disabled:cursor-not-allowed"
            >
              {isGenerating ? (
                <>
                  <Loader2 size={16} className="animate-spin" />
                  <span>Generating Application...</span>
                </>
              ) : (
                <>
                  <PlayCircle size={16} />
                  <span>Generate Application</span>
                </>
              )}
            </button>
          </div>
        </div>
      </div>

      {/* ── Error Banner ── */}
      {error && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-[#EF4444]/40 bg-[#EF4444]/10 p-4 text-xs text-[#EF4444]"
        >
          <AlertCircle size={18} className="shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold text-sm">Generation Error</p>
            <p className="text-[#F8FAFC]/90 mt-1 leading-relaxed">{error}</p>
          </div>
        </div>
      )}

      {/* ── Modern Generation Pipeline Stepper ── */}
      {runState !== "idle" && (
        <div className="rounded-xl border border-[#263247] bg-[#111827] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {runState === "completed" ? (
                <CheckCircle2 size={16} className="text-[#22C55E]" />
              ) : runState === "failed" ? (
                <XCircle size={16} className="text-[#EF4444]" />
              ) : (
                <Loader2 size={16} className="animate-spin text-[#22D3EE]" />
              )}
              <h2 className="text-xs font-semibold uppercase tracking-wider text-[#F8FAFC]">
                Full-Stack Generation Pipeline
              </h2>
            </div>
            <span className="font-mono text-[11px] text-[#94A3B8]">
              {runState === "completed"
                ? `${result?.filesCount ?? 0} files generated`
                : runState === "failed"
                ? "Halted with error"
                : `Active: ${aiConfig.provider} (${aiConfig.model})`}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-2.5">
            {PIPELINE_STEPS.map((step, idx) => {
              const st = computeStepStatus(step, idx);
              return (
                <div
                  key={step.id}
                  className={`rounded-lg border p-3 space-y-1.5 ${
                    st === "completed"
                      ? "border-[#22C55E]/30 bg-[#22C55E]/10"
                      : st === "processing"
                      ? "border-[#6366F1] bg-[#6366F1]/15"
                      : st === "failed"
                      ? "border-[#EF4444]/40 bg-[#EF4444]/10"
                      : st === "skipped"
                      ? "border-[#F59E0B]/30 bg-[#F59E0B]/10"
                      : "border-[#263247] bg-[#090D18]"
                  }`}
                >
                  <div className="text-[11px] font-semibold text-[#F8FAFC] leading-tight">
                    {idx + 1}. {step.label}
                  </div>
                  <StepStatusBadge status={st} />
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ── Skeleton Loading Placeholder ── */}
      {isGenerating && (
        <div className="rounded-xl border border-[#263247] bg-[#111827] p-6 space-y-4">
          <div className="h-5 w-64 rounded bg-[#182235] animate-pulse" />
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="h-28 rounded-xl border border-[#263247] bg-[#090D18] animate-pulse" />
            <div className="h-28 rounded-xl border border-[#263247] bg-[#090D18] animate-pulse" />
            <div className="h-28 rounded-xl border border-[#263247] bg-[#090D18] animate-pulse" />
          </div>
          <p className="text-xs text-[#94A3B8] text-center">
            Planning full-stack architecture and generating SQLite + Express + React deliverables...
          </p>
        </div>
      )}

      {/* ── Output Workspace ── */}
      {result && (
        <div className="space-y-6">
          {/* Result Action Banner */}
          <div className="rounded-xl border border-[#263247] bg-[#111827] p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 className="text-xl font-bold text-[#F8FAFC]">{result.definition.name}</h2>
                <span className="rounded-full border border-[#6366F1]/40 bg-[#6366F1]/15 px-2.5 py-0.5 font-mono text-[11px] text-[#22D3EE]">
                  v{result.definition.version}
                </span>
                <span className="rounded-full border border-[#263247] bg-[#182235] px-2.5 py-0.5 font-mono text-[11px] text-[#94A3B8]">
                  {result.filesCount} files · {result.definition.entities.length} entities
                </span>
              </div>
              <p className="text-xs text-[#94A3B8]">{result.definition.description}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={handleDownload}
                className="inline-flex items-center gap-2 rounded-lg bg-[#22C55E] hover:bg-[#16A34A] px-4 py-2 text-xs font-semibold text-[#090D18] transition-colors"
              >
                <Download size={14} />
                <span>Download Full-Stack Project</span>
              </button>
              <button
                type="button"
                onClick={handleOpenInTester}
                className="inline-flex items-center gap-2 rounded-lg border border-[#263247] bg-[#182235] hover:border-[#6366F1]/60 px-4 py-2 text-xs font-semibold text-[#F8FAFC] transition-colors"
              >
                <ExternalLink size={14} className="text-[#22D3EE]" />
                <span>Open in API Tester</span>
              </button>
              <button
                type="button"
                onClick={() => setActiveTab("verification")}
                className="inline-flex items-center gap-2 rounded-lg border border-[#263247] bg-[#090D18] hover:border-[#22C55E]/50 px-3.5 py-2 text-xs font-semibold text-[#F8FAFC] transition-colors"
              >
                <FileText size={14} className="text-[#22C55E]" />
                <span>View Verification Report</span>
              </button>
            </div>
          </div>

          {/* Tabs Navigation */}
          <div className="rounded-xl border border-[#263247] bg-[#111827] overflow-hidden">
            <div className="flex items-center gap-1 border-b border-[#263247] px-4 pt-2 overflow-x-auto">
              {(
                [
                  { id: "preview", label: "Application Preview", icon: Monitor },
                  { id: "frontend", label: "Frontend Code", icon: Code2 },
                  { id: "backend", label: "Backend Code", icon: Server },
                  { id: "database", label: "Database Schema", icon: Database },
                  { id: "openapi", label: "API Specification", icon: FileCode2 },
                  { id: "verification", label: "Verification Results", icon: ShieldCheck },
                ] as { id: OutputTab; label: string; icon: typeof Monitor }[]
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

            {/* ── Tab 1: Simulated Application Preview ── */}
            {activeTab === "preview" && (
              <div className="p-5 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-[#F59E0B]/30 bg-[#F59E0B]/10 px-4 py-3 text-xs">
                  <div className="flex items-center gap-2 text-[#F59E0B]">
                    <Sparkles size={14} className="shrink-0" />
                    <span>
                      <strong>Simulated Application Preview</strong> — Interactive in-browser UI simulation derived from the generated React schema. Download and run the ZIP locally to execute the live Express + SQLite server.
                    </span>
                  </div>

                  {/* Responsive Preview Viewport Controls */}
                  <div className="inline-flex items-center gap-1 rounded-lg border border-[#263247] bg-[#090D18] p-1 shrink-0">
                    {(
                      [
                        { id: "desktop", label: "Desktop", icon: Monitor },
                        { id: "tablet", label: "Tablet", icon: Tablet },
                        { id: "mobile", label: "Mobile", icon: Smartphone },
                      ] as { id: PreviewViewport; label: string; icon: typeof Monitor }[]
                    ).map(({ id, label, icon: Icon }) => (
                      <button
                        key={id}
                        type="button"
                        onClick={() => setPreviewViewport(id)}
                        title={`${label} viewport preview`}
                        className={`inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-medium transition-colors ${
                          previewViewport === id
                            ? "bg-[#6366F1] text-white"
                            : "text-[#94A3B8] hover:text-[#F8FAFC]"
                        }`}
                      >
                        <Icon size={12} />
                        <span className="hidden sm:inline">{label}</span>
                      </button>
                    ))}
                  </div>
                </div>

                {/* Browser-Style Preview Container */}
                <div
                  className={`mx-auto rounded-xl border border-[#263247] bg-[#090D18] shadow-2xl overflow-hidden transition-all ${
                    previewViewport === "mobile"
                      ? "max-w-[390px]"
                      : previewViewport === "tablet"
                      ? "max-w-[780px]"
                      : "w-full"
                  }`}
                >
                  {/* Browser Chrome */}
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#263247] bg-[#182235] px-4 py-2.5">
                    <div className="flex items-center gap-1.5">
                      <span className="h-2.5 w-2.5 rounded-full bg-[#EF4444]/80" />
                      <span className="h-2.5 w-2.5 rounded-full bg-[#F59E0B]/80" />
                      <span className="h-2.5 w-2.5 rounded-full bg-[#22C55E]/80" />
                    </div>
                    <div className="flex-1 max-w-md mx-2 rounded-md border border-[#263247] bg-[#090D18] px-3 py-1 font-mono text-[11px] text-[#94A3B8] truncate text-center">
                      simulated-preview://{result.definition.slug}/{previewEntity || ""}
                    </div>
                    <span className="rounded px-2 py-0.5 font-mono text-[10px] font-semibold bg-[#F59E0B]/15 text-[#F59E0B] border border-[#F59E0B]/30">
                      Simulated Application Preview
                    </span>
                  </div>

                  {/* App Shell Inside Browser Frame */}
                  <div className="p-4 sm:p-5 space-y-4">
                    {previewToast && (
                      <div className="rounded-lg border border-[#22C55E]/40 bg-[#22C55E]/15 px-3 py-2 text-xs text-[#22C55E]">
                        {previewToast}
                      </div>
                    )}

                    <div
                      className={`grid gap-4 min-h-[380px] ${
                        previewViewport === "mobile" ? "grid-cols-1" : "grid-cols-1 md:grid-cols-4"
                      }`}
                    >
                      {/* Simulated Sidebar */}
                      <div className="rounded-xl border border-[#263247] bg-[#111827] p-3 space-y-1.5">
                        <div className="px-2 pb-2 mb-1 border-b border-[#263247]">
                          <p className="text-xs font-bold text-[#F8FAFC] truncate">
                            {result.definition.name}
                          </p>
                          <p className="text-[10px] text-[#94A3B8]">Generated Navigation</p>
                        </div>
                        {result.definition.entities.map((ent) => {
                          const count = (previewStore[ent.name] || []).length;
                          const active = previewEntity === ent.name;
                          return (
                            <button
                              key={ent.name}
                              type="button"
                              onClick={() => {
                                setPreviewEntity(ent.name);
                                setPreviewSearch("");
                              }}
                              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs transition-colors ${
                                active
                                  ? "bg-[#6366F1]/20 text-[#22D3EE] border border-[#6366F1]/40 font-semibold"
                                  : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
                              }`}
                            >
                              <span className="flex items-center gap-2 truncate">
                                <Database size={13} className="shrink-0" />
                                <span className="truncate">{ent.displayName}</span>
                              </span>
                              <span className="font-mono text-[10px] px-1.5 rounded bg-[#090D18] text-[#94A3B8]">
                                {count}
                              </span>
                            </button>
                          );
                        })}
                      </div>

                      {/* Simulated Content Table */}
                      <div
                        className={`${
                          previewViewport === "mobile" ? "" : "md:col-span-3"
                        } rounded-xl border border-[#263247] bg-[#111827] p-4 space-y-4 min-w-0`}
                      >
                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                          <div>
                            <h3 className="text-sm font-bold text-[#F8FAFC]">
                              {result.definition.entities.find((e) => e.name === previewEntity)
                                ?.displayName || previewEntity}
                            </h3>
                            <p className="text-[11px] text-[#94A3B8]">
                              Interactive UI simulation ({previewViewport} layout)
                            </p>
                          </div>

                          <div className="flex items-center gap-2 flex-wrap">
                            <input
                              type="text"
                              value={previewSearch}
                              onChange={(e) => setPreviewSearch(e.target.value)}
                              placeholder="Filter..."
                              className="px-2.5 py-1.5 rounded-lg border border-[#263247] bg-[#090D18] text-xs text-[#F8FAFC] placeholder-[#94A3B8]/60 focus:border-[#6366F1] focus:outline-none w-36"
                            />
                            <button
                              type="button"
                              onClick={() => {
                                setPreviewFormState({});
                                setPreviewModalOpen(true);
                              }}
                              className="px-3 py-1.5 rounded-lg bg-[#6366F1] hover:bg-[#5558E6] text-white text-xs font-semibold transition-colors"
                            >
                              + New Record
                            </button>
                          </div>
                        </div>

                        {(() => {
                          const curEntity = result.definition.entities.find(
                            (e) => e.name === previewEntity
                          );
                          const rows = (previewStore[previewEntity] || []).filter((r) => {
                            if (!previewSearch) return true;
                            return Object.values(r).some((v) =>
                              String(v).toLowerCase().includes(previewSearch.toLowerCase())
                            );
                          });
                          if (!curEntity) return null;

                          return (
                            <div className="overflow-x-auto rounded-lg border border-[#263247]">
                              <table className="w-full text-left text-xs">
                                <thead className="bg-[#090D18] text-[#94A3B8] uppercase font-mono text-[10px] border-b border-[#263247]">
                                  <tr>
                                    {curEntity.fields.map((f) => (
                                      <th key={f.name} className="px-3 py-2 whitespace-nowrap">
                                        {f.label}
                                      </th>
                                    ))}
                                    <th className="px-3 py-2 text-right">Action</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-[#263247]/70 font-mono">
                                  {rows.length === 0 ? (
                                    <tr>
                                      <td
                                        colSpan={curEntity.fields.length + 1}
                                        className="px-4 py-8 text-center text-[#94A3B8]"
                                      >
                                        No simulated records. Click &ldquo;+ New Record&rdquo; to test the form.
                                      </td>
                                    </tr>
                                  ) : (
                                    rows.map((row, idx) => (
                                      <tr key={idx} className="hover:bg-[#182235]/40">
                                        {curEntity.fields.map((f) => (
                                          <td key={f.name} className="px-3 py-2 text-[#F8FAFC] whitespace-nowrap">
                                            {String(row[f.name] ?? "—")}
                                          </td>
                                        ))}
                                        <td className="px-3 py-2 text-right">
                                          <button
                                            type="button"
                                            onClick={() => {
                                              setPreviewStore((prev) => ({
                                                ...prev,
                                                [previewEntity]: (prev[previewEntity] || []).filter(
                                                  (_, i) => i !== idx
                                                ),
                                              }));
                                              setPreviewToast("Simulated record removed.");
                                              setTimeout(() => setPreviewToast(null), 2000);
                                            }}
                                            className="text-[#EF4444] hover:underline text-[11px]"
                                          >
                                            Delete
                                          </button>
                                        </td>
                                      </tr>
                                    ))
                                  )}
                                </tbody>
                              </table>
                            </div>
                          );
                        })()}

                        {previewModalOpen &&
                          (() => {
                            const curEntity = result.definition.entities.find(
                              (e) => e.name === previewEntity
                            );
                            if (!curEntity) return null;

                            const handleSaveNewRecord = () => {
                              const newId = "rec-" + Date.now().toString(36);
                              const newRow = {
                                [curEntity.identityField]: newId,
                                ...previewFormState,
                              };
                              setPreviewStore((prev) => ({
                                ...prev,
                                [previewEntity]: [newRow, ...(prev[previewEntity] || [])],
                              }));
                              setPreviewModalOpen(false);
                              setPreviewToast(`Simulated ${curEntity.singularName} created.`);
                              setTimeout(() => setPreviewToast(null), 2500);
                            };

                            return (
                              <div className="p-4 rounded-xl border border-[#6366F1]/40 bg-[#090D18] space-y-3">
                                <div className="flex items-center justify-between pb-2 border-b border-[#263247]">
                                  <span className="text-xs font-bold text-[#F8FAFC]">
                                    Create {curEntity.singularName} (Simulated Form)
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() => setPreviewModalOpen(false)}
                                    className="text-xs text-[#94A3B8] hover:text-[#F8FAFC]"
                                  >
                                    Close
                                  </button>
                                </div>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                                  {curEntity.fields
                                    .filter((f) => !f.isIdentity)
                                    .map((f) => (
                                      <div key={f.name}>
                                        <label className="block text-[11px] text-[#94A3B8] mb-1">
                                          {f.label}
                                          {f.required && <span className="text-[#EF4444]">*</span>}
                                        </label>
                                        <input
                                          type={
                                            f.type === "number" || f.type === "integer"
                                              ? "number"
                                              : "text"
                                          }
                                          value={previewFormState[f.name] || ""}
                                          onChange={(e) =>
                                            setPreviewFormState((prev) => ({
                                              ...prev,
                                              [f.name]:
                                                f.type === "number" || f.type === "integer"
                                                  ? Number(e.target.value)
                                                  : e.target.value,
                                            }))
                                          }
                                          placeholder={`Enter ${f.label.toLowerCase()}...`}
                                          className="w-full px-2.5 py-1.5 rounded-lg border border-[#263247] bg-[#111827] text-xs text-[#F8FAFC] focus:border-[#6366F1] focus:outline-none"
                                        />
                                      </div>
                                    ))}
                                </div>
                                <div className="flex justify-end gap-2 pt-2 border-t border-[#263247]">
                                  <button
                                    type="button"
                                    onClick={() => setPreviewModalOpen(false)}
                                    className="px-3 py-1.5 rounded-lg border border-[#263247] text-xs text-[#94A3B8]"
                                  >
                                    Cancel
                                  </button>
                                  <button
                                    type="button"
                                    onClick={handleSaveNewRecord}
                                    className="px-4 py-1.5 rounded-lg bg-[#22C55E] text-[#090D18] text-xs font-semibold"
                                  >
                                    Save Record
                                  </button>
                                </div>
                              </div>
                            );
                          })()}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* ── Tab 2: Frontend Code ── */}
            {activeTab === "frontend" && (
              <div className="grid grid-cols-1 md:grid-cols-12 min-h-[460px]">
                <div className="md:col-span-4 border-b md:border-b-0 md:border-r border-[#263247] bg-[#090D18]/60 p-3 space-y-1 max-h-[520px] overflow-y-auto">
                  <span className="block px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                    Frontend Files ({frontendFiles.length})
                  </span>
                  {frontendFiles.map((f) => (
                    <button
                      key={f}
                      type="button"
                      onClick={() => setSelectedFrontendFile(f)}
                      className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs font-mono truncate transition-colors ${
                        selectedFrontendFile === f
                          ? "bg-[#6366F1] text-white"
                          : "text-[#94A3B8] hover:bg-[#182235] hover:text-[#F8FAFC]"
                      }`}
                    >
                      {f.replace("frontend/", "")}
                    </button>
                  ))}
                </div>
                <div className="md:col-span-8 p-5 space-y-3 min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-mono text-[#22D3EE] truncate">
                      {selectedFrontendFile || "Select a file"}
                    </span>
                    {selectedFrontendFile && result.previews[selectedFrontendFile] && (
                      <CopyButton text={result.previews[selectedFrontendFile]} />
                    )}
                  </div>
                  {selectedFrontendFile && result.previews[selectedFrontendFile] ? (
                    <CodeBlock code={result.previews[selectedFrontendFile]} maxHeight="480px" />
                  ) : (
                    <div className="p-8 text-center text-xs text-[#94A3B8] rounded-xl border border-[#263247]">
                      Select a frontend source file to inspect code.
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* ── Tab 3: Backend Code ── */}
            {activeTab === "backend" && (
              <div className="grid grid-cols-1 md:grid-cols-12 min-h-[460px]">
                <div className="md:col-span-4 border-b md:border-b-0 md:border-r border-[#263247] bg-[#090D18]/60 p-3 space-y-1 max-h-[520px] overflow-y-auto">
                  <span className="block px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                    Backend &amp; Config ({backendFiles.length})
                  </span>
                  {backendFiles.map((f) => (
                    <button
                      key={f}
                      type="button"
                      onClick={() => setSelectedBackendFile(f)}
                      className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs font-mono truncate transition-colors ${
                        selectedBackendFile === f
                          ? "bg-[#6366F1] text-white"
                          : "text-[#94A3B8] hover:bg-[#182235] hover:text-[#F8FAFC]"
                      }`}
                    >
                      {f.replace("backend/", "")}
                    </button>
                  ))}
                </div>
                <div className="md:col-span-8 p-5 space-y-3 min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-mono text-[#22D3EE] truncate">
                      {selectedBackendFile || "Select a file"}
                    </span>
                    {selectedBackendFile && result.previews[selectedBackendFile] && (
                      <CopyButton text={result.previews[selectedBackendFile]} />
                    )}
                  </div>
                  {selectedBackendFile && result.previews[selectedBackendFile] ? (
                    <CodeBlock code={result.previews[selectedBackendFile]} maxHeight="480px" />
                  ) : (
                    <div className="p-8 text-center text-xs text-[#94A3B8] rounded-xl border border-[#263247]">
                      Select a backend source file to inspect code.
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* ── Tab 4: Database Schema ── */}
            {activeTab === "database" && (
              <div className="p-5 space-y-6">
                <div>
                  <div className="flex items-center justify-between mb-3">
                    <div>
                      <h3 className="text-sm font-semibold text-[#F8FAFC]">
                        Entities &amp; Relational Schema Models ({result.definition.entities.length})
                      </h3>
                      <p className="text-xs text-[#94A3B8]">
                        Storage engine: {result.definition.storage.type.toUpperCase()} ({result.definition.storage.databaseFileName})
                      </p>
                    </div>
                    {schemaPreview && <CopyButton text={schemaPreview} label="Copy SQL / DB Code" />}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 mb-5">
                    {result.definition.entities.map((entity) => (
                      <div
                        key={entity.name}
                        className="rounded-xl border border-[#263247] bg-[#090D18] p-4 space-y-2.5"
                      >
                        <div className="flex items-center justify-between border-b border-[#263247] pb-2">
                          <span className="font-semibold text-xs text-[#F8FAFC] flex items-center gap-1.5">
                            <Database size={13} className="text-[#22D3EE]" />
                            {entity.name}
                          </span>
                          <span className="font-mono text-[10px] text-[#94A3B8]">
                            PK: {entity.identityField}
                          </span>
                        </div>
                        <div className="space-y-1">
                          {entity.fields.map((f) => (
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

                  {schemaPreview && <CodeBlock code={schemaPreview} maxHeight="360px" />}
                </div>
              </div>
            )}

            {/* ── Tab 5: API Specification ── */}
            {activeTab === "openapi" && (
              <div className="p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs text-[#94A3B8]">
                    openapi.json · {result.definition.apiBindings.length} API bindings
                  </span>
                  <div className="flex items-center gap-2">
                    <CopyButton text={result.previews["openapi.json"] || "{}"} label="Copy Spec" />
                    <button
                      type="button"
                      onClick={handleOpenInTester}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-[#6366F1] hover:bg-[#5558E6] px-3 py-1.5 text-xs font-semibold text-white transition-colors"
                    >
                      <ExternalLink size={12} />
                      <span>Open in API Tester</span>
                    </button>
                  </div>
                </div>
                <CodeBlock code={result.previews["openapi.json"] || "{}"} maxHeight="520px" />
              </div>
            )}

            {/* ── Tab 6: Verification Results ── */}
            {activeTab === "verification" && (
              <div className="p-5 space-y-6">
                <GenerationTransparencyCard report={result.transparency} />

                {result.verification ? (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#263247] bg-[#090D18] p-4">
                      <div className="flex items-center gap-2.5">
                        <ShieldCheck
                          size={18}
                          className={
                            result.verification.overallStatus === "PASSED"
                              ? "text-[#22C55E]"
                              : "text-[#EF4444]"
                          }
                        />
                        <div>
                          <p className="text-sm font-bold text-[#F8FAFC]">
                            Verification Status: {result.verification.overallStatus}
                          </p>
                          <p className="text-xs text-[#94A3B8]">
                            Executed checks reflect real Node/Express/SQLite verification. Unexecuted browser/component suites are explicitly marked.
                          </p>
                        </div>
                      </div>
                      <span className="font-mono text-xs text-[#94A3B8]">
                        Duration: {result.verification.durationMs}ms
                      </span>
                    </div>

                    {/* Executed Test Suites */}
                    <div className="space-y-2">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-[#22C55E]">
                        Executed Runtime Verification Suites
                      </h3>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        {/* Backend Build */}
                        <div className="rounded-xl border border-[#263247] bg-[#090D18] p-4 space-y-2">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-sm text-[#F8FAFC]">
                              Backend &amp; Frontend Build Check
                            </span>
                            <span className="px-2 py-0.5 rounded font-mono text-[10px] font-bold bg-[#22C55E]/15 text-[#22C55E]">
                              {result.verification.backendBuild.status} / {result.verification.frontendBuild.status}
                            </span>
                          </div>
                          <p className="text-xs text-[#94A3B8]">
                            Verified syntax, imports, and generated module integrity before packaging.
                          </p>
                        </div>

                        {/* Functional */}
                        <div className="rounded-xl border border-[#263247] bg-[#090D18] p-4 space-y-2.5">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-sm text-[#F8FAFC]">API Functional Tests</span>
                            <span className="px-2 py-0.5 rounded font-mono text-[10px] font-bold bg-[#22C55E]/15 text-[#22C55E]">
                              {result.verification.apiFunctionalTests.passed}/
                              {result.verification.apiFunctionalTests.total} PASSED
                            </span>
                          </div>
                          <ul className="space-y-1 text-xs font-mono text-[#94A3B8] max-h-40 overflow-y-auto">
                            {result.verification.apiFunctionalTests.details.map((d, i) => (
                              <li key={i} className="flex items-start gap-2">
                                <CheckCircle2 size={12} className="text-[#22C55E] shrink-0 mt-0.5" />
                                <span>{d}</span>
                              </li>
                            ))}
                          </ul>
                        </div>

                        {/* Contract */}
                        <div className="rounded-xl border border-[#263247] bg-[#090D18] p-4 space-y-2.5">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-sm text-[#F8FAFC]">Contract Validation</span>
                            <span className="px-2 py-0.5 rounded font-mono text-[10px] font-bold bg-[#22C55E]/15 text-[#22C55E]">
                              {result.verification.apiContractTests.passed}/
                              {result.verification.apiContractTests.total} PASSED
                            </span>
                          </div>
                          <ul className="space-y-1 text-xs font-mono text-[#94A3B8] max-h-40 overflow-y-auto">
                            {result.verification.apiContractTests.details.map((d, i) => (
                              <li key={i} className="flex items-start gap-2">
                                <CheckCircle2 size={12} className="text-[#22C55E] shrink-0 mt-0.5" />
                                <span>{d}</span>
                              </li>
                            ))}
                          </ul>
                        </div>

                        {/* E2E & Persistence */}
                        <div className="rounded-xl border border-[#263247] bg-[#090D18] p-4 space-y-2.5">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-sm text-[#F8FAFC]">
                              Database Persistence &amp; E2E Workflows
                            </span>
                            <span className="px-2 py-0.5 rounded font-mono text-[10px] font-bold bg-[#22C55E]/15 text-[#22C55E]">
                              {result.verification.e2eWorkflowTests.passed}/
                              {result.verification.e2eWorkflowTests.total} VERIFIED
                            </span>
                          </div>
                          <ul className="space-y-1 text-xs font-mono text-[#94A3B8] max-h-40 overflow-y-auto">
                            {result.verification.e2eWorkflowTests.details.map((d, i) => (
                              <li key={i} className="flex items-start gap-2">
                                <Database size={12} className="text-[#22D3EE] shrink-0 mt-0.5" />
                                <span>{d}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    </div>

                    {/* Generated But Unexecuted Suites (Clear Distinction!) */}
                    <div className="space-y-2 pt-2">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-[#F59E0B]">
                        Generated Test Suites (Not Executed In-Process)
                      </h3>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div className="rounded-xl border border-[#263247] bg-[#090D18] p-4 space-y-2">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-sm text-[#F8FAFC]">
                              Vitest Frontend Unit Suite
                            </span>
                            <span className="px-2 py-0.5 rounded font-mono text-[10px] font-bold bg-[#F59E0B]/15 text-[#F59E0B] border border-[#F59E0B]/30">
                              {result.verification.frontendUnitTests.status} (UNEXECUTED)
                            </span>
                          </div>
                          <p className="text-xs text-[#94A3B8]">
                            {result.verification.frontendUnitTests.reason ||
                              "Generated inside frontend tests. Run locally with npm test --prefix frontend."}
                          </p>
                        </div>

                        <div className="rounded-xl border border-[#263247] bg-[#090D18] p-4 space-y-2">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-sm text-[#F8FAFC]">
                              Playwright Browser E2E Suite
                            </span>
                            <span className="px-2 py-0.5 rounded font-mono text-[10px] font-bold bg-[#F59E0B]/15 text-[#F59E0B] border border-[#F59E0B]/30">
                              {result.verification.e2eWorkflowTests.browserE2EStatus || "NOT_EXECUTED"} (UNEXECUTED)
                            </span>
                          </div>
                          <p className="text-xs text-[#94A3B8]">
                            {result.verification.e2eWorkflowTests.browserE2EReason ||
                              "Generated in tests/e2e/workflow.spec.ts. Run locally with npx playwright test."}
                          </p>
                        </div>
                      </div>
                    </div>
                  </>
                ) : (
                  <div className="p-8 text-center text-xs text-[#94A3B8] rounded-xl border border-[#263247] bg-[#090D18]">
                    Runtime verification was skipped for this generation run. Enable &ldquo;Run Automated Runtime Verification&rdquo; to execute live backend and persistence checks.
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
