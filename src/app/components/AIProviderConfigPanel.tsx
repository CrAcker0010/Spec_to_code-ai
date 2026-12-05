"use client";

import { useState, useEffect, useCallback } from "react";
import {
  Cpu,
  Cloud,
  CheckCircle2,
  XCircle,
  Loader2,
  RefreshCw,
  Eye,
  EyeOff,
  Zap,
  AlertCircle,
} from "lucide-react";
import type {
  AIProviderConfig,
  GenerationMode,
  AIModelInfo,
} from "@/lib/ai/types";

const LOCAL_STORAGE_KEY = "stcai_provider_prefs_v1";
const DEFAULT_OLLAMA_ENDPOINT = "http://localhost:11434";
const DEFAULT_OLLAMA_MODEL = "qwen2.5-coder:3b";

type SimplifiedProviderOption = "ollama" | "api";

interface AIProviderConfigPanelProps {
  onConfigChange?: (config: AIProviderConfig, mode: GenerationMode) => void;
  disabled?: boolean;
  compact?: boolean;
}

export default function AIProviderConfigPanel({
  onConfigChange,
  disabled = false,
  compact = false,
}: AIProviderConfigPanelProps) {
  const [selectedOption, setSelectedOption] = useState<SimplifiedProviderOption>("ollama");

  // Option 1: Ollama Model state
  const [ollamaBaseUrl, setOllamaBaseUrl] = useState<string>(DEFAULT_OLLAMA_ENDPOINT);
  const [ollamaModel, setOllamaModel] = useState<string>(DEFAULT_OLLAMA_MODEL);
  const [installedModels, setInstalledModels] = useState<AIModelInfo[]>([]);
  const [customOllamaModelMode, setCustomOllamaModelMode] = useState<boolean>(false);
  const [discoveringModels, setDiscoveringModels] = useState<boolean>(false);

  // Option 2: API state (API key strictly stays in memory — never persisted)
  const [apiBaseUrl, setApiBaseUrl] = useState<string>("");
  const [apiKey, setApiKey] = useState<string>("");
  const [apiModel, setApiModel] = useState<string>("gpt-4o-mini");
  const [showApiKey, setShowApiKey] = useState<boolean>(false);

  // Shared Connection Test Status
  const [testStatus, setTestStatus] = useState<"idle" | "testing" | "success" | "error">("idle");
  const [testMessage, setTestMessage] = useState<string>("");
  const [testLatencyMs, setTestLatencyMs] = useState<number | undefined>(undefined);

  // Auto-discover installed Ollama models
  const discoverOllamaModels = useCallback(async (endpoint: string) => {
    setDiscoveringModels(true);
    try {
      const res = await fetch("/api/ai", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "test-connection",
          config: {
            provider: "ollama",
            baseUrl: endpoint.trim() || DEFAULT_OLLAMA_ENDPOINT,
          },
        }),
      });
      const data = await res.json();
      if (res.ok && data.success) {
        const models: AIModelInfo[] = Array.isArray(data.models) ? data.models : [];
        setInstalledModels(models);
        setTestStatus("success");
        setTestLatencyMs(data.latencyMs);
        setTestMessage(
          models.length > 0
            ? `Connected · ${models.length} local model${models.length !== 1 ? "s" : ""} available`
            : "Connected to Ollama daemon (no models installed yet)"
        );
        if (models.length > 0) {
          setOllamaModel((prev) => {
            if (models.some((m) => m.name === prev || m.id === prev)) return prev;
            const preferred = models.find((m) => m.name.includes("qwen2.5-coder:3b"));
            return preferred ? preferred.name : models[0].name || models[0].id;
          });
          setCustomOllamaModelMode(false);
        }
      } else {
        setInstalledModels([]);
        setTestStatus("error");
        setTestLatencyMs(data.latencyMs);
        setTestMessage(data.error || "Unable to reach local Ollama daemon.");
      }
    } catch (err) {
      setInstalledModels([]);
      setTestStatus("error");
      setTestMessage(
        err instanceof Error ? err.message : "Network error connecting to Ollama."
      );
    } finally {
      setDiscoveringModels(false);
    }
  }, []);

  // Load saved non-sensitive preferences on mount and run initial Ollama discovery
  useEffect(() => {
    let initialEndpoint = DEFAULT_OLLAMA_ENDPOINT;
    let initialOption: SimplifiedProviderOption = "ollama";

    try {
      const raw = localStorage.getItem(LOCAL_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed.selectedOption === "ollama" || parsed.selectedOption === "api") {
          initialOption = parsed.selectedOption;
          setSelectedOption(initialOption);
        }
        if (typeof parsed.ollamaBaseUrl === "string" && parsed.ollamaBaseUrl.trim()) {
          initialEndpoint = parsed.ollamaBaseUrl.trim();
          setOllamaBaseUrl(initialEndpoint);
        }
        if (typeof parsed.ollamaModel === "string" && parsed.ollamaModel.trim()) {
          setOllamaModel(parsed.ollamaModel.trim());
        }
        if (typeof parsed.apiBaseUrl === "string") {
          setApiBaseUrl(parsed.apiBaseUrl);
        }
        if (typeof parsed.apiModel === "string" && parsed.apiModel.trim()) {
          setApiModel(parsed.apiModel);
        }
      }
    } catch {
      // ignore storage read error
    }

    if (initialOption === "ollama") {
      discoverOllamaModels(initialEndpoint);
    }
  }, [discoverOllamaModels]);

  // Persist non-sensitive preferences and notify parent workspace
  useEffect(() => {
    try {
      // Security: Never store apiKey in localStorage
      localStorage.setItem(
        LOCAL_STORAGE_KEY,
        JSON.stringify({
          selectedOption,
          ollamaBaseUrl,
          ollamaModel,
          apiBaseUrl,
          apiModel,
        })
      );
    } catch {
      // ignore storage write error
    }

    if (onConfigChange) {
      if (selectedOption === "ollama") {
        onConfigChange(
          {
            provider: "ollama",
            model: ollamaModel.trim() || DEFAULT_OLLAMA_MODEL,
            baseUrl: ollamaBaseUrl.trim() || DEFAULT_OLLAMA_ENDPOINT,
            timeoutMs: 120000,
          },
          "ai"
        );
      } else {
        onConfigChange(
          {
            provider: "cloud",
            model: apiModel.trim() || "gpt-4o-mini",
            baseUrl: apiBaseUrl.trim() || undefined,
            apiKey: apiKey.trim() || undefined,
            timeoutMs: 120000,
          },
          "ai"
        );
      }
    }
  }, [selectedOption, ollamaBaseUrl, ollamaModel, apiBaseUrl, apiModel, apiKey, onConfigChange]);

  const handleOptionSwitch = (opt: SimplifiedProviderOption) => {
    setSelectedOption(opt);
    setTestStatus("idle");
    setTestMessage("");
    setTestLatencyMs(undefined);
    if (opt === "ollama") {
      discoverOllamaModels(ollamaBaseUrl);
    }
  };

  const handleTestConnection = async () => {
    if (selectedOption === "ollama") {
      await discoverOllamaModels(ollamaBaseUrl);
      return;
    }

    setTestStatus("testing");
    setTestMessage("");
    setTestLatencyMs(undefined);

    try {
      const res = await fetch("/api/ai", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "test-connection",
          config: {
            provider: "cloud",
            model: apiModel.trim() || "gpt-4o-mini",
            baseUrl: apiBaseUrl.trim() || undefined,
            apiKey: apiKey.trim() || undefined,
          },
        }),
      });
      const data = await res.json();
      if (res.ok && data.success) {
        setTestStatus("success");
        setTestLatencyMs(data.latencyMs);
        const count = Array.isArray(data.models) ? data.models.length : 0;
        setTestMessage(
          count > 0
            ? `API endpoint reachable (${data.latencyMs ?? 0}ms) · ${count} models accessible`
            : `API endpoint connected (${data.latencyMs ?? 0}ms)`
        );
      } else {
        setTestStatus("error");
        setTestLatencyMs(data.latencyMs);
        setTestMessage(data.error || "API connection failed. Verify endpoint, key, and model.");
      }
    } catch (err) {
      setTestStatus("error");
      setTestMessage(err instanceof Error ? err.message : "Network error testing API connection.");
    }
  };

  return (
    <div className="rounded-xl border border-[#263247] bg-[#111827] p-4 sm:p-5 space-y-4">
      <div className="flex items-center justify-between gap-2">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8]">
            AI Model Configuration
          </h3>
          <p className="text-[11px] text-[#94A3B8]/80 mt-0.5">
            Local Ollama runs free on your machine by default. Switch to API for external endpoints.
          </p>
        </div>

        {/* Live Status Pill */}
        <div className="shrink-0">
          {testStatus === "testing" || discoveringModels ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#6366F1]/40 bg-[#6366F1]/10 px-2.5 py-1 text-[11px] font-medium text-[#6366F1]">
              <Loader2 size={12} className="animate-spin" />
              Checking
            </span>
          ) : testStatus === "success" ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#22C55E]/40 bg-[#22C55E]/10 px-2.5 py-1 text-[11px] font-medium text-[#22C55E]">
              <CheckCircle2 size={12} />
              Connected{testLatencyMs !== undefined ? ` (${testLatencyMs}ms)` : ""}
            </span>
          ) : testStatus === "error" ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#EF4444]/40 bg-[#EF4444]/10 px-2.5 py-1 text-[11px] font-medium text-[#EF4444]">
              <XCircle size={12} />
              Disconnected
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#263247] bg-[#182235] px-2.5 py-1 text-[11px] font-medium text-[#94A3B8]">
              Not Tested
            </span>
          )}
        </div>
      </div>

      {/* Exactly Two Top-Level Options */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3" role="radiogroup" aria-label="AI Provider Option">
        <button
          type="button"
          role="radio"
          aria-checked={selectedOption === "ollama"}
          onClick={() => handleOptionSwitch("ollama")}
          disabled={disabled}
          className={`flex items-start gap-3 rounded-xl border p-3.5 text-left transition-all cursor-pointer ${
            selectedOption === "ollama"
              ? "border-[#6366F1] bg-[#6366F1]/10 ring-1 ring-[#6366F1]/40"
              : "border-[#263247] bg-[#090D18]/70 hover:border-[#6366F1]/40 hover:bg-[#182235]/60"
          }`}
        >
          <div
            className={`mt-0.5 rounded-lg p-2 ${
              selectedOption === "ollama"
                ? "bg-[#6366F1]/20 text-[#22D3EE]"
                : "bg-[#182235] text-[#94A3B8]"
            }`}
          >
            <Cpu size={18} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-[#F8FAFC]">Ollama Model</span>
              <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide bg-[#22C55E]/15 text-[#22C55E] border border-[#22C55E]/30">
                Free · Local
              </span>
            </div>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Local model inference on your machine with zero API costs.
            </p>
          </div>
        </button>

        <button
          type="button"
          role="radio"
          aria-checked={selectedOption === "api"}
          onClick={() => handleOptionSwitch("api")}
          disabled={disabled}
          className={`flex items-start gap-3 rounded-xl border p-3.5 text-left transition-all cursor-pointer ${
            selectedOption === "api"
              ? "border-[#6366F1] bg-[#6366F1]/10 ring-1 ring-[#6366F1]/40"
              : "border-[#263247] bg-[#090D18]/70 hover:border-[#6366F1]/40 hover:bg-[#182235]/60"
          }`}
        >
          <div
            className={`mt-0.5 rounded-lg p-2 ${
              selectedOption === "api"
                ? "bg-[#6366F1]/20 text-[#22D3EE]"
                : "bg-[#182235] text-[#94A3B8]"
            }`}
          >
            <Cloud size={18} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-[#F8FAFC]">API</span>
              <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide bg-[#182235] text-[#94A3B8] border border-[#263247]">
                External
              </span>
            </div>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Connect any supported external AI endpoint using your API key.
            </p>
          </div>
        </button>
      </div>

      {/* Option 1: Ollama Model Controls */}
      {selectedOption === "ollama" ? (
        <div className="space-y-3 pt-1">
          <div className={`grid gap-3 ${compact ? "grid-cols-1" : "grid-cols-1 md:grid-cols-2"}`}>
            {/* Local Model Selection */}
            <div>
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <label htmlFor="ollama-model-select" className="text-xs font-medium text-[#F8FAFC]">
                  Local Model
                </label>
                <button
                  type="button"
                  onClick={() => discoverOllamaModels(ollamaBaseUrl)}
                  disabled={disabled || discoveringModels}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-[#22D3EE] hover:underline disabled:opacity-50"
                >
                  <RefreshCw size={11} className={discoveringModels ? "animate-spin" : ""} />
                  Refresh Installed
                </button>
              </div>

              {installedModels.length > 0 && !customOllamaModelMode ? (
                <div className="space-y-1.5">
                  <select
                    id="ollama-model-select"
                    value={installedModels.some((m) => (m.name || m.id) === ollamaModel) ? ollamaModel : "__custom__"}
                    onChange={(e) => {
                      if (e.target.value === "__custom__") {
                        setCustomOllamaModelMode(true);
                      } else {
                        setOllamaModel(e.target.value);
                      }
                    }}
                    disabled={disabled}
                    className="w-full rounded-lg border border-[#263247] bg-[#090D18] px-3 py-2 text-xs font-mono text-[#F8FAFC] focus:border-[#6366F1] focus:outline-none"
                  >
                    {installedModels.map((m) => {
                      const val = m.name || m.id;
                      return (
                        <option key={val} value={val}>
                          {val} {m.size ? `(${(m.size / 1e9).toFixed(1)} GB)` : ""}
                        </option>
                      );
                    })}
                    <option value="__custom__">Enter custom model tag...</option>
                  </select>
                </div>
              ) : (
                <div className="space-y-1.5">
                  <input
                    id="ollama-model-select"
                    type="text"
                    value={ollamaModel}
                    onChange={(e) => setOllamaModel(e.target.value)}
                    disabled={disabled}
                    placeholder={DEFAULT_OLLAMA_MODEL}
                    className="w-full rounded-lg border border-[#263247] bg-[#090D18] px-3 py-2 text-xs font-mono text-[#F8FAFC] placeholder-[#94A3B8]/50 focus:border-[#6366F1] focus:outline-none"
                  />
                  {installedModels.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setCustomOllamaModelMode(false)}
                      className="text-[11px] text-[#22D3EE] hover:underline"
                    >
                      Select from {installedModels.length} discovered model(s)
                    </button>
                  )}
                </div>
              )}
            </div>

            {/* Ollama Endpoint Configuration */}
            <div>
              <label htmlFor="ollama-endpoint-input" className="block text-xs font-medium text-[#F8FAFC] mb-1.5">
                Ollama Endpoint
              </label>
              <div className="flex items-center gap-2">
                <input
                  id="ollama-endpoint-input"
                  type="text"
                  value={ollamaBaseUrl}
                  onChange={(e) => setOllamaBaseUrl(e.target.value)}
                  disabled={disabled}
                  placeholder={DEFAULT_OLLAMA_ENDPOINT}
                  className="flex-1 min-w-0 rounded-lg border border-[#263247] bg-[#090D18] px-3 py-2 text-xs font-mono text-[#F8FAFC] placeholder-[#94A3B8]/50 focus:border-[#6366F1] focus:outline-none"
                />
                <button
                  type="button"
                  onClick={handleTestConnection}
                  disabled={disabled || testStatus === "testing" || discoveringModels}
                  className="shrink-0 inline-flex items-center gap-1.5 rounded-lg border border-[#263247] bg-[#182235] hover:border-[#6366F1]/60 px-3 py-2 text-xs font-semibold text-[#F8FAFC] transition-colors disabled:opacity-50"
                >
                  {testStatus === "testing" || discoveringModels ? (
                    <Loader2 size={13} className="animate-spin text-[#22D3EE]" />
                  ) : (
                    <Zap size={13} className="text-[#22D3EE]" />
                  )}
                  Test Connection
                </button>
              </div>
            </div>
          </div>

          {installedModels.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-[#94A3B8]">
              <span>Installed models:</span>
              {installedModels.slice(0, 6).map((m) => {
                const name = m.name || m.id;
                const active = ollamaModel === name;
                return (
                  <button
                    key={name}
                    type="button"
                    onClick={() => {
                      setCustomOllamaModelMode(false);
                      setOllamaModel(name);
                    }}
                    disabled={disabled}
                    className={`rounded-md px-2 py-0.5 font-mono transition-colors ${
                      active
                        ? "bg-[#6366F1]/25 text-[#22D3EE] border border-[#6366F1]/50"
                        : "bg-[#182235] text-[#94A3B8] border border-[#263247] hover:text-[#F8FAFC]"
                    }`}
                  >
                    {name}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      ) : (
        /* Option 2: External API Controls */
        <div className="space-y-3 pt-1">
          <div className={`grid gap-3 ${compact ? "grid-cols-1" : "grid-cols-1 md:grid-cols-3"}`}>
            <div>
              <label htmlFor="api-endpoint-input" className="block text-xs font-medium text-[#F8FAFC] mb-1.5">
                API Endpoint / Base URL
              </label>
              <input
                id="api-endpoint-input"
                type="text"
                value={apiBaseUrl}
                onChange={(e) => setApiBaseUrl(e.target.value)}
                disabled={disabled}
                placeholder="https://api.openai.com/v1"
                className="w-full rounded-lg border border-[#263247] bg-[#090D18] px-3 py-2 text-xs font-mono text-[#F8FAFC] placeholder-[#94A3B8]/50 focus:border-[#6366F1] focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="api-key-input" className="block text-xs font-medium text-[#F8FAFC] mb-1.5">
                API Key <span className="text-[#94A3B8] font-normal">(memory only)</span>
              </label>
              <div className="relative">
                <input
                  id="api-key-input"
                  type={showApiKey ? "text" : "password"}
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  disabled={disabled}
                  autoComplete="off"
                  placeholder="Enter key or use .env.local"
                  className="w-full rounded-lg border border-[#263247] bg-[#090D18] pl-3 pr-9 py-2 text-xs font-mono text-[#F8FAFC] placeholder-[#94A3B8]/50 focus:border-[#6366F1] focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowApiKey((v) => !v)}
                  aria-label={showApiKey ? "Hide API key" : "Show API key"}
                  className="absolute right-2.5 top-2 text-[#94A3B8] hover:text-[#F8FAFC]"
                >
                  {showApiKey ? <EyeOff size={14} /> : <Eye size={14} />}
                </button>
              </div>
            </div>

            <div>
              <label htmlFor="api-model-input" className="block text-xs font-medium text-[#F8FAFC] mb-1.5">
                Model Name
              </label>
              <div className="flex items-center gap-2">
                <input
                  id="api-model-input"
                  type="text"
                  value={apiModel}
                  onChange={(e) => setApiModel(e.target.value)}
                  disabled={disabled}
                  placeholder="gpt-4o-mini"
                  className="flex-1 min-w-0 rounded-lg border border-[#263247] bg-[#090D18] px-3 py-2 text-xs font-mono text-[#F8FAFC] placeholder-[#94A3B8]/50 focus:border-[#6366F1] focus:outline-none"
                />
                <button
                  type="button"
                  onClick={handleTestConnection}
                  disabled={disabled || testStatus === "testing"}
                  className="shrink-0 inline-flex items-center gap-1.5 rounded-lg border border-[#263247] bg-[#182235] hover:border-[#6366F1]/60 px-3 py-2 text-xs font-semibold text-[#F8FAFC] transition-colors disabled:opacity-50"
                >
                  {testStatus === "testing" ? (
                    <Loader2 size={13} className="animate-spin text-[#22D3EE]" />
                  ) : (
                    <Zap size={13} className="text-[#22D3EE]" />
                  )}
                  Test
                </button>
              </div>
            </div>
          </div>
          <p className="text-[11px] text-[#94A3B8]">
            API keys remain strictly in memory for the current session and are never persisted to browser storage. Leave key/URL blank to use server `.env.local` values if configured.
          </p>
        </div>
      )}

      {/* Connection Status Message / Error Banner */}
      {testStatus === "success" && testMessage && (
        <div className="flex items-center gap-2 rounded-lg border border-[#22C55E]/30 bg-[#22C55E]/10 px-3 py-2 text-xs text-[#22C55E]">
          <CheckCircle2 size={14} className="shrink-0" />
          <span>{testMessage}</span>
        </div>
      )}

      {testStatus === "error" && testMessage && (
        <div className="flex items-start gap-2 rounded-lg border border-[#EF4444]/30 bg-[#EF4444]/10 px-3 py-2.5 text-xs text-[#EF4444]">
          <AlertCircle size={14} className="shrink-0 mt-0.5" />
          <span>{testMessage}</span>
        </div>
      )}
    </div>
  );
}
