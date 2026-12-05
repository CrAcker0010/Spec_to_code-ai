"use client";

import React from "react";
import {
  CheckCircle2,
  Circle,
  ChevronRight,
  Database,
  FileCode,
  Sliders,
  Shield,
  Eye,
  Lock,
  Play,
  FileCheck,
  FileDown,
} from "lucide-react";

export type AuditTabType = "discovery" | "functional" | "contract" | "security" | "reports";

export interface WorkflowStep {
  id: number;
  label: string;
  shortLabel: string;
  tab: AuditTabType;
  subAction?: string;
  isComplete: boolean;
  isActive: boolean;
}

interface WorkflowStepperProps {
  activeTab: AuditTabType;
  onNavigateTab: (tab: AuditTabType) => void;
  hasInventory: boolean;
  hasPlan: boolean;
  hasFixtures: boolean;
  hasSelectedDomains: boolean;
  hasReviewedRequests: boolean;
  isAuthorized: boolean;
  hasRunTests: boolean;
  hasEvidence: boolean;
}

export function WorkflowStepper({
  activeTab,
  onNavigateTab,
  hasInventory,
  hasPlan,
  hasFixtures,
  hasSelectedDomains,
  hasReviewedRequests,
  isAuthorized,
  hasRunTests,
  hasEvidence,
}: WorkflowStepperProps) {
  const steps: WorkflowStep[] = [
    {
      id: 1,
      label: "IMPORT OR DISCOVER API",
      shortLabel: "1. Discover",
      tab: "discovery",
      isComplete: hasInventory,
      isActive: activeTab === "discovery",
    },
    {
      id: 2,
      label: "GENERATE TEST PLAN",
      shortLabel: "2. Plan",
      tab: "contract",
      isComplete: hasPlan,
      isActive: activeTab === "contract" && !hasPlan,
    },
    {
      id: 3,
      label: "CONFIGURE MISSING FIXTURES",
      shortLabel: "3. Fixtures",
      tab: "contract",
      isComplete: hasPlan && hasFixtures,
      isActive: activeTab === "contract" && hasPlan && !hasFixtures,
    },
    {
      id: 4,
      label: "SELECT SECURITY DOMAINS",
      shortLabel: "4. Domains",
      tab: "security",
      isComplete: hasSelectedDomains,
      isActive: activeTab === "security" && !hasRunTests,
    },
    {
      id: 5,
      label: "REVIEW REQUESTS",
      shortLabel: "5. Review",
      tab: "functional",
      isComplete: hasReviewedRequests,
      isActive: activeTab === "functional",
    },
    {
      id: 6,
      label: "CONFIRM AUTHORIZATION",
      shortLabel: "6. Authorize",
      tab: "security",
      isComplete: isAuthorized,
      isActive: false,
    },
    {
      id: 7,
      label: "RUN TESTS",
      shortLabel: "7. Execute",
      tab: "security",
      isComplete: hasRunTests,
      isActive: activeTab === "security" && hasRunTests,
    },
    {
      id: 8,
      label: "REVIEW EVIDENCE",
      shortLabel: "8. Evidence",
      tab: "security",
      isComplete: hasEvidence,
      isActive: activeTab === "security" && hasEvidence,
    },
    {
      id: 9,
      label: "EXPORT REPORT",
      shortLabel: "9. Export",
      tab: "reports",
      isComplete: activeTab === "reports" && hasRunTests,
      isActive: activeTab === "reports",
    },
  ];

  return (
    <div className="w-full bg-[#111827] border border-[#263247] rounded-xl p-3 my-3">
      <div className="flex items-center justify-between pb-2 mb-2 border-b border-[#263247] px-2">
        <span className="text-[11px] font-mono uppercase tracking-wider text-[#94A3B8] font-semibold flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-full bg-[#22D3EE]" />
          API Assessment Workflow (9 Stages)
        </span>
        <span className="text-[10px] font-mono text-[#94A3B8]">
          Click any stage to navigate
        </span>
      </div>

      {/* Horizontal step flow */}
      <div className="flex items-center gap-1 overflow-x-auto pb-1">
        {steps.map((step, idx) => {
          const isCurrent = step.isActive;
          const isDone = step.isComplete;

          return (
            <React.Fragment key={step.id}>
              <button
                type="button"
                onClick={() => onNavigateTab(step.tab)}
                className={`group flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-mono transition-colors shrink-0 cursor-pointer text-left ${
                  isCurrent
                    ? "bg-[#6366F1] text-white font-semibold"
                    : isDone
                    ? "bg-[#182235] text-[#22C55E] hover:bg-[#182235]/80 border border-[#22C55E]/30"
                    : "bg-[#090D18] text-[#94A3B8] hover:bg-[#182235] hover:text-[#F8FAFC] border border-[#263247]"
                }`}
                title={`Stage ${step.id}: ${step.label} (${step.tab.toUpperCase()})`}
              >
                {isDone ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-[#22C55E] shrink-0" />
                ) : isCurrent ? (
                  <span className="w-3.5 h-3.5 rounded-full bg-white text-[#6366F1] flex items-center justify-center text-[9px] font-bold shrink-0">
                    {step.id}
                  </span>
                ) : (
                  <Circle className="w-3.5 h-3.5 text-[#94A3B8]/60 shrink-0" />
                )}
                <span className="whitespace-nowrap font-medium text-[11px]">
                  {step.shortLabel}
                </span>
              </button>

              {idx < steps.length - 1 && (
                <ChevronRight className="w-3 h-3 text-[#263247] shrink-0" />
              )}
            </React.Fragment>
          );
        })}
      </div>
    </div>
  );
}
