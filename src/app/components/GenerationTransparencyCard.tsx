"use client";

import { CheckCircle2, XCircle, Clock, Sparkles } from "lucide-react";
import type { GenerationTransparencyReport } from "@/lib/ai/types";

interface GenerationTransparencyCardProps {
  report?: GenerationTransparencyReport | null;
}

export default function GenerationTransparencyCard({
  report,
}: GenerationTransparencyCardProps) {
  if (!report) return null;

  const isHeuristic = report.mode === "heuristic";

  return (
    <div className="rounded-xl border border-[#263247] bg-[#111827] p-5 space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-[#263247]">
        <div>
          <span className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8] flex items-center gap-1.5">
            <Sparkles size={13} className="text-[#22D3EE]" />
            Generation Transparency &amp; Provenance
          </span>
          <p className="text-xs text-[#94A3B8] mt-0.5">
            Execution log verifying provider invocations, schema validation, and deterministic steps.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <span
            className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${
              isHeuristic
                ? "bg-[#22C55E]/15 text-[#22C55E] border-[#22C55E]/30"
                : "bg-[#6366F1]/15 text-[#22D3EE] border-[#6366F1]/40"
            }`}
          >
            {isHeuristic ? "DETERMINISTIC FALLBACK" : "AI-POWERED"}
          </span>

          <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono bg-[#182235] text-[#F8FAFC] border border-[#263247]">
            {report.provider} · {report.model}
          </span>

          <span className="px-2 py-0.5 rounded text-[11px] font-mono text-[#94A3B8] flex items-center gap-1">
            <Clock size={12} />
            {report.totalDurationMs}ms
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {report.stages.map((stage, idx) => (
          <div
            key={idx}
            className="p-3.5 rounded-xl border border-[#263247] bg-[#090D18] space-y-2"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[#F8FAFC] flex items-center gap-1.5">
                {stage.status === "success" ? (
                  <CheckCircle2 size={13} className="text-[#22C55E]" />
                ) : (
                  <XCircle size={13} className="text-[#EF4444]" />
                )}
                {stage.stage.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())}
              </span>
              <span className="text-[11px] font-mono text-[#94A3B8]">
                {stage.durationMs}ms
              </span>
            </div>

            <div className="flex items-center justify-between text-[11px] text-[#94A3B8] font-mono">
              <span>
                {stage.isAi ? (
                  <span className="px-1.5 py-0.5 rounded bg-[#6366F1]/15 text-[#22D3EE] text-[10px]">
                    AI-Derived ({stage.provider})
                  </span>
                ) : (
                  <span className="px-1.5 py-0.5 rounded bg-[#182235] text-[#94A3B8] text-[10px]">
                    Deterministic
                  </span>
                )}
              </span>

              <span>
                {stage.validationResult ? (
                  <span className="text-[#22C55E]">Schema Verified</span>
                ) : (
                  <span className="text-[#EF4444]">Validation Failed</span>
                )}
                {stage.retries > 0 && ` (${stage.retries} retries)`}
              </span>
            </div>

            {stage.error && (
              <p className="text-[11px] text-[#EF4444] bg-[#EF4444]/10 p-2 rounded border border-[#EF4444]/30">
                {stage.error}
              </p>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
