"use client";

import React, { useState } from "react";
import {
  ShieldCheck,
  Globe,
  Wifi,
  WifiOff,
  Clock,
  Sparkles,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  BookOpen,
  Info,
} from "lucide-react";
import type { ConnectivityCheckResult } from "@/lib/domains/types";
import {
  FIXTURE_A_LIBRARY_SPEC,
  FIXTURE_B_USER_MANAGEMENT_SPEC,
  FIXTURE_C_ECOMMERCE_SPEC,
  BROKEN_CONTRACT_SPEC,
  LIBRARY_API_PRESET,
  TRUTHFUL_FAILURE_PRESET,
} from "@/fixtures/demo-presets";
import type { TestCase } from "@/lib/tester/types";

interface HeaderBarProps {
  baseUrl: string;
  onBaseUrlChange: (newUrl: string) => void;
  connectivity: ConnectivityCheckResult | null;
  checkingConnectivity: boolean;
  onCheckConnectivity: () => Promise<void>;
  activeDemoFixtureName: string | null;
  onLoadSpecPreset: (name: string, content: string) => void;
  onLoadFunctionalPreset: (name: string, tests: TestCase[]) => void;
}

export function HeaderBar({
  baseUrl,
  onBaseUrlChange,
  connectivity,
  checkingConnectivity,
  onCheckConnectivity,
  activeDemoFixtureName,
  onLoadSpecPreset,
  onLoadFunctionalPreset,
}: HeaderBarProps) {
  const [showDemoMenu, setShowDemoMenu] = useState(false);
  const [showTechDetails, setShowTechDetails] = useState(false);

  return (
    <header className="border-b border-[#263247] pb-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        {/* Brand & Module Description */}
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-[#6366F1]/15 border border-[#6366F1]/30 text-[#22D3EE] shrink-0">
            <ShieldCheck size={24} />
          </div>
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-[#F8FAFC]">
                API Tester &amp; Security Workbench
              </h1>
              <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-[#182235] text-[#22D3EE] border border-[#263247] font-mono">
                Spec to Code AI
              </span>
              {activeDemoFixtureName && (
                <span className="text-[11px] px-2 py-0.5 rounded-full bg-[#182235] text-[#F59E0B] border border-[#F59E0B]/40 font-mono flex items-center gap-1">
                  <Info size={11} /> Demo: {activeDemoFixtureName}
                </span>
              )}
            </div>
            <p className="text-xs text-[#94A3B8] mt-0.5">
              API Discovery, Sequential Functional Testing, OpenAPI Contract Validation &amp; OWASP Security Scanning
            </p>
          </div>
        </div>

        {/* Right side controls: Target URL, Connectivity Check, and Demo Fixtures Button */}
        <div className="flex flex-wrap items-center gap-3">
          {/* Target URL with Pre-flight Ping Button */}
          <div className="flex items-center bg-[#111827] border border-[#263247] rounded-xl px-3 py-1.5 focus-within:border-[#6366F1] transition-colors">
            <Globe size={14} className="text-[#94A3B8] mr-2 shrink-0" />
            <span className="text-xs text-[#94A3B8] font-mono mr-1.5">Target:</span>
            <input
              type="text"
              value={baseUrl}
              onChange={(e) => onBaseUrlChange(e.target.value)}
              placeholder="http://localhost:3001"
              className="bg-transparent text-xs font-mono text-[#F8FAFC] focus:outline-none w-44 sm:w-56"
            />
            <button
              type="button"
              onClick={onCheckConnectivity}
              disabled={checkingConnectivity}
              className="ml-2 px-2.5 py-1 rounded-lg bg-[#182235] hover:bg-[#6366F1] text-[11px] font-medium text-[#F8FAFC] transition-colors flex items-center gap-1"
              title="Test connection to target API before running test suites"
            >
              {checkingConnectivity ? (
                <>
                  <Clock size={11} className="animate-spin text-[#22D3EE]" />
                  Testing...
                </>
              ) : (
                <>
                  <Wifi size={11} className="text-[#22C55E]" />
                  Test Ping
                </>
              )}
            </button>
          </div>

          {/* Separate Examples & Demo Fixtures Menu */}
          <div className="relative">
            <button
              type="button"
              onClick={() => setShowDemoMenu(!showDemoMenu)}
              className="px-3 py-2 rounded-xl border border-[#263247] bg-[#111827] hover:bg-[#182235] text-xs text-[#F8FAFC] font-medium flex items-center gap-2 transition-colors"
            >
              <BookOpen size={14} className="text-[#F59E0B]" />
              Examples &amp; Demo Fixtures
              <ChevronDown size={14} className="text-[#94A3B8]" />
            </button>

            {showDemoMenu && (
              <div className="absolute right-0 mt-2 w-80 rounded-2xl border border-slate-700 bg-slate-900/95 backdrop-blur-md p-3 shadow-2xl z-50 space-y-2 text-xs">
                <div className="border-b border-slate-800 pb-2 px-1">
                  <span className="font-bold text-white block">Controlled Demo Fixtures</span>
                  <span className="text-[11px] text-slate-400">
                    Use these sample APIs to verify discovery, schemas, and contract rules safely.
                  </span>
                </div>

                <div className="space-y-1">
                  <button
                    type="button"
                    onClick={() => {
                      onLoadSpecPreset("Library Management API", FIXTURE_A_LIBRARY_SPEC);
                      onLoadFunctionalPreset("Library API (10 Tests)", LIBRARY_API_PRESET);
                      setShowDemoMenu(false);
                    }}
                    className="w-full text-left p-2 rounded-xl hover:bg-slate-800/80 transition flex items-start gap-2 text-slate-300 hover:text-white"
                  >
                    <span className="text-blue-400 mt-0.5">•</span>
                    <div>
                      <p className="font-semibold text-white">Fixture A: Library Management API</p>
                      <p className="text-[10px] text-slate-400">OpenAPI 3.1 CRUD endpoints (/books), price & available fields</p>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      onLoadSpecPreset("User Management API", FIXTURE_B_USER_MANAGEMENT_SPEC);
                      setShowDemoMenu(false);
                    }}
                    className="w-full text-left p-2 rounded-xl hover:bg-slate-800/80 transition flex items-start gap-2 text-purple-300 hover:text-white"
                  >
                    <span className="text-purple-400 mt-0.5">•</span>
                    <div>
                      <p className="font-semibold text-white">Fixture B: User Management API (YAML)</p>
                      <p className="text-[10px] text-slate-400">OpenAPI 3.0 YAML, Bearer JWT Auth, role enums (/users)</p>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      onLoadSpecPreset("E-Commerce Orders & Catalog API", FIXTURE_C_ECOMMERCE_SPEC);
                      setShowDemoMenu(false);
                    }}
                    className="w-full text-left p-2 rounded-xl hover:bg-slate-800/80 transition flex items-start gap-2 text-emerald-300 hover:text-white"
                  >
                    <span className="text-emerald-400 mt-0.5">•</span>
                    <div>
                      <p className="font-semibold text-white">Fixture C: E-Commerce Orders & Catalog</p>
                      <p className="text-[10px] text-slate-400">OpenAPI 3.1 nested order items array, category enums & bounds</p>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      onLoadFunctionalPreset("Truthful Failure & SSRF Preset", TRUTHFUL_FAILURE_PRESET);
                      setShowDemoMenu(false);
                    }}
                    className="w-full text-left p-2 rounded-xl hover:bg-slate-800/80 transition flex items-start gap-2 text-rose-300 hover:text-white"
                  >
                    <span className="text-rose-400 mt-0.5">•</span>
                    <div>
                      <p className="font-semibold text-white">Functional: Failure & SSRF Preset</p>
                      <p className="text-[10px] text-slate-400">Tests deliberate status mismatch and metadata SSRF blocks</p>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      onLoadSpecPreset("Broken Negative Contract Spec", BROKEN_CONTRACT_SPEC);
                      setShowDemoMenu(false);
                    }}
                    className="w-full text-left p-2 rounded-xl hover:bg-slate-800/80 transition flex items-start gap-2 text-rose-300 hover:text-white"
                  >
                    <span className="text-rose-400 mt-0.5">•</span>
                    <div>
                      <p className="font-semibold text-white">Contract: Broken Negative Spec</p>
                      <p className="text-[10px] text-slate-400">Contradictory schema to verify truthful contract violation detection</p>
                    </div>
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Connectivity Status Banner */}
      {connectivity && (
        <div
          className={`rounded-xl p-3 border text-xs transition flex flex-col sm:flex-row sm:items-center justify-between gap-2 ${
            connectivity.reachable
              ? "bg-emerald-950/20 border-emerald-900/60 text-emerald-300"
              : "bg-rose-950/30 border-rose-900/70 text-rose-300"
          }`}
        >
          <div className="flex items-center gap-2">
            {connectivity.reachable ? (
              <Wifi size={16} className="text-emerald-400 shrink-0" />
            ) : (
              <WifiOff size={16} className="text-rose-400 shrink-0" />
            )}
            <div>
              <span className="font-bold">
                {connectivity.reachable ? "Target API Reachable:" : "Connection Failure:"}
              </span>{" "}
              {connectivity.reachable
                ? `Successfully connected to ${baseUrl} (HTTP ${connectivity.statusCode || 200}, ${connectivity.latencyMs}ms)`
                : connectivity.friendlyMessage}
            </div>
          </div>

          {!connectivity.reachable && connectivity.technicalDetails && (
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setShowTechDetails(!showTechDetails)}
                className="underline text-[11px] text-slate-400 hover:text-white flex items-center gap-1"
              >
                {showTechDetails ? "Hide technical error" : "View technical error"}
                {showTechDetails ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
              </button>
            </div>
          )}
        </div>
      )}

      {/* Technical Error Expandable Drawer */}
      {!connectivity?.reachable && connectivity?.technicalDetails && showTechDetails && (
        <div className="p-3 rounded-xl border border-slate-800 bg-slate-950 font-mono text-[11px] text-slate-300 overflow-x-auto">
          <p className="text-slate-500 mb-1 font-sans font-semibold">Technical Socket / DNS Details:</p>
          <pre>{connectivity.technicalDetails}</pre>
        </div>
      )}
    </header>
  );
}
