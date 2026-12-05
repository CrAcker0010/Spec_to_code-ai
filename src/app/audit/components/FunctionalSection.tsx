"use client";

import React, { useState } from "react";
import {
  Play,
  Clock,
  Plus,
  Trash2,
  CheckCircle2,
  XCircle,
  AlertCircle,
  Sliders,
  Sparkles,
  Layers,
} from "lucide-react";
import type {
  HttpMethod,
  TestCase,
  TestResult,
  TestSuiteResponse,
  AssertionRule,
  AssertionOperator,
} from "@/lib/tester/types";
import { MethodBadge, OriginBadge } from "./Badges";

interface FunctionalSectionProps {
  functionalTab: "suite" | "single";
  onSelectTab: (tab: "suite" | "single") => void;
  suiteTests: TestCase[];
  onSuiteTestsChange: (tests: TestCase[]) => void;
  suiteRunning: boolean;
  suiteResponse: TestSuiteResponse | null;
  onRunSuite: () => Promise<void>;
  selectedResult: TestResult | null;
  onSelectResult: (r: TestResult | null) => void;
  // Single test props
  singleMethod: HttpMethod;
  onSingleMethodChange: (m: HttpMethod) => void;
  singleEndpoint: string;
  onSingleEndpointChange: (ep: string) => void;
  singleExpectedStatus: number;
  onSingleExpectedStatusChange: (s: number) => void;
  singleBody: string;
  onSingleBodyChange: (b: string) => void;
  singleHeaders: Array<{ key: string; value: string }>;
  onSingleHeadersChange: (h: Array<{ key: string; value: string }>) => void;
  singleAssertions: AssertionRule[];
  onSingleAssertionsChange: (a: AssertionRule[]) => void;
  singleRunning: boolean;
  singleResult: TestResult | null;
  singleError: string;
  onRunSingle: () => Promise<void>;
}

export function FunctionalSection({
  functionalTab,
  onSelectTab,
  suiteTests,
  onSuiteTestsChange,
  suiteRunning,
  suiteResponse,
  onRunSuite,
  selectedResult,
  onSelectResult,
  singleMethod,
  onSingleMethodChange,
  singleEndpoint,
  onSingleEndpointChange,
  singleExpectedStatus,
  onSingleExpectedStatusChange,
  singleBody,
  onSingleBodyChange,
  singleHeaders,
  onSingleHeadersChange,
  singleAssertions,
  onSingleAssertionsChange,
  singleRunning,
  singleResult,
  singleError,
  onRunSingle,
}: FunctionalSectionProps) {
  return (
    <div className="space-y-6">
      {/* Sub-tab navigation */}
      <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
        <button
          type="button"
          onClick={() => onSelectTab("suite")}
          className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
            functionalTab === "suite" ? "bg-blue-600 text-white shadow" : "text-slate-400 hover:text-white"
          }`}
        >
          Sequential CRUD Suites ({suiteTests.length} tests)
        </button>
        <button
          type="button"
          onClick={() => onSelectTab("single")}
          className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
            functionalTab === "single" ? "bg-blue-600 text-white shadow" : "text-slate-400 hover:text-white"
          }`}
        >
          Custom Request Builder
        </button>
      </div>

      {/* Sequential Test Suite View */}
      {functionalTab === "suite" && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900 p-4">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                Sequential Functional Test Suite
                <OriginBadge origin="DEMO_PRESET" />
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Executes chained CRUD tests with dynamic variable injection (e.g. captures assigned id from POST and passes to GET/PUT/DELETE)
              </p>
            </div>

            <button
              type="button"
              onClick={onRunSuite}
              disabled={suiteRunning || suiteTests.length === 0}
              className="flex items-center gap-2 rounded-xl bg-blue-600 px-5 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50 transition shadow-lg shadow-blue-500/20"
            >
              {suiteRunning ? (
                <>
                  <Clock size={14} className="animate-spin" /> Executing Suite...
                </>
              ) : (
                <>
                  <Play size={14} /> Run Sequential Suite ({suiteTests.length})
                </>
              )}
            </button>
          </div>

          {/* Suite Results Summary Counter */}
          {suiteResponse && (
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 rounded-2xl border border-slate-800 bg-slate-900 p-4 text-center">
              <div>
                <p className="text-xs text-slate-400">Total Tests</p>
                <p className="text-xl font-bold text-white">{suiteResponse.summary.total}</p>
              </div>
              <div>
                <p className="text-xs text-emerald-400">Passed</p>
                <p className="text-xl font-bold text-emerald-400">{suiteResponse.summary.passed}</p>
              </div>
              <div>
                <p className="text-xs text-amber-400">Failed</p>
                <p className="text-xl font-bold text-amber-400">{suiteResponse.summary.failed}</p>
              </div>
              <div>
                <p className="text-xs text-rose-400">Errors</p>
                <p className="text-xl font-bold text-rose-400">{suiteResponse.summary.errors}</p>
              </div>
              <div>
                <p className="text-xs text-blue-400">Duration</p>
                <p className="text-xl font-bold text-blue-300">{suiteResponse.summary.durationMs}ms</p>
              </div>
            </div>
          )}

          {/* Test List and Inspector */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 px-1">
                Configured Test Cases ({suiteTests.length})
              </h3>
              <div className="space-y-2 max-h-[520px] overflow-y-auto pr-1">
                {suiteTests.map((test) => {
                  const result = suiteResponse?.results.find((r) => r.id === test.id);
                  const isInspecting = selectedResult?.id === test.id;

                  return (
                    <div
                      key={test.id}
                      onClick={() => result && onSelectResult(result)}
                      className={`p-3 rounded-xl border transition cursor-pointer flex items-center justify-between gap-3 text-xs ${
                        isInspecting
                          ? "border-blue-500 bg-blue-950/20"
                          : "border-slate-800 bg-slate-900 hover:border-slate-700"
                      }`}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <MethodBadge method={test.method} />
                        <div className="min-w-0">
                          <p className="font-medium text-white truncate">{test.name}</p>
                          <p className="text-[11px] text-slate-400 font-mono truncate">{test.endpoint}</p>
                        </div>
                      </div>

                      {result && (
                        <span
                          className={`px-2 py-0.5 text-[10px] font-bold rounded-full border ${
                            result.status === "PASS"
                              ? "bg-emerald-950 text-emerald-300 border-emerald-800"
                              : result.status === "FAIL"
                              ? "bg-amber-950 text-amber-300 border-amber-800"
                              : "bg-rose-950 text-rose-300 border-rose-800"
                          }`}
                        >
                          {result.status}
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Test Execution Details */}
            <div className="lg:col-span-7">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 px-1 mb-2">
                Execution Breakdown & Assertions
              </h3>
              {selectedResult ? (
                <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5 space-y-4 text-xs">
                  <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                    <div>
                      <span className="font-bold text-white text-sm">{selectedResult.name}</span>
                      <p className="font-mono text-slate-400 text-[11px] mt-0.5">{selectedResult.url}</p>
                    </div>
                    <span
                      className={`px-3 py-1 font-bold rounded-full border ${
                        selectedResult.status === "PASS"
                          ? "bg-emerald-950 text-emerald-300 border-emerald-800"
                          : selectedResult.status === "FAIL"
                          ? "bg-amber-950 text-amber-300 border-amber-800"
                          : "bg-rose-950 text-rose-300 border-rose-800"
                      }`}
                    >
                      {selectedResult.status} ({selectedResult.durationMs}ms)
                    </span>
                  </div>

                  {selectedResult.assertions.length > 0 && (
                    <div className="space-y-1.5">
                      <h4 className="font-semibold text-slate-300">Assertion Evaluations:</h4>
                      {selectedResult.assertions.map((a, i) => (
                        <div
                          key={i}
                          className={`p-2.5 rounded-lg border font-mono text-[11px] flex items-center justify-between ${
                            a.passed
                              ? "border-emerald-900/50 bg-emerald-950/20 text-emerald-300"
                              : "border-rose-900/50 bg-rose-950/20 text-rose-300"
                          }`}
                        >
                          <span>{a.message}</span>
                          <span className="font-bold">{a.passed ? "✓ PASS" : "✗ FAIL"}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {selectedResult.error && (
                    <div className="p-3 rounded-lg border border-rose-900/50 bg-rose-950/30 text-rose-300 font-mono">
                      {selectedResult.error}
                    </div>
                  )}

                  {selectedResult.responsePreview && (
                    <div>
                      <h4 className="font-semibold text-slate-300 mb-1">Response Body Preview:</h4>
                      <pre className="p-3 rounded-xl border border-slate-800 bg-slate-950 font-mono text-slate-300 overflow-x-auto max-h-48">
                        {selectedResult.responsePreview.bodySnippet}
                      </pre>
                    </div>
                  )}
                </div>
              ) : (
                <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-12 text-center text-slate-500">
                  <Sliders size={36} className="mx-auto mb-2 opacity-40" />
                  <p className="text-xs font-medium">Select an executed test from the left to view assertion results</p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Custom Request Builder */}
      {functionalTab === "single" && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5 space-y-4 text-xs">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
            <div className="md:col-span-2">
              <select
                value={singleMethod}
                onChange={(e) => onSingleMethodChange(e.target.value as HttpMethod)}
                className="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-white font-mono"
              >
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="PATCH">PATCH</option>
                <option value="DELETE">DELETE</option>
              </select>
            </div>

            <div className="md:col-span-8">
              <input
                type="text"
                value={singleEndpoint}
                onChange={(e) => onSingleEndpointChange(e.target.value)}
                placeholder="/health"
                className="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-white font-mono"
              />
            </div>

            <div className="md:col-span-2">
              <button
                type="button"
                onClick={onRunSingle}
                disabled={singleRunning}
                className="w-full flex items-center justify-center gap-2 rounded-xl bg-blue-600 p-2.5 text-white font-semibold hover:bg-blue-700"
              >
                {singleRunning ? <Clock size={14} className="animate-spin" /> : <Play size={14} />}
                Execute
              </button>
            </div>
          </div>

          {singleResult && (
            <div className="p-4 rounded-xl border border-slate-800 bg-slate-950 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-bold text-white">Status: {singleResult.status} (HTTP {singleResult.httpStatus})</span>
                <span className="text-slate-400">{singleResult.durationMs}ms</span>
              </div>
              {singleResult.responsePreview && (
                <pre className="p-3 rounded-lg border border-slate-800 bg-slate-900 overflow-x-auto">
                  {singleResult.responsePreview.bodySnippet}
                </pre>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
