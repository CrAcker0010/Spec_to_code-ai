"use client";

import React, { useState, useEffect } from "react";
import {
  Layers,
  CheckCircle2,
  FileCode2,
  ShieldAlert,
  FileText,
  Sliders,
} from "lucide-react";
import type { HttpMethod, TestCase, TestResult, TestSuiteResponse, AssertionRule } from "@/lib/tester/types";
import { LIBRARY_API_PRESET } from "@/lib/tester/presets";
import type {
  OpenApiSpecSummary,
  ContractTestSuiteResponse,
} from "@/lib/contract/types";
import type { AuthTestSuiteResponse, AuthTestRequest } from "@/lib/security/types";
import type { AuthzTestSuiteResponse, AuthzTestSuiteRequest } from "@/lib/security/authz-types";
import type { InputSecuritySuiteResponse, InputSecuritySuiteRequest } from "@/lib/security/input-types";
import type { DisclosureScanResponse, DisclosureScanRequest } from "@/lib/security/disclosure-types";
import type { MisconfigScanResponse, MisconfigScanRequest } from "@/lib/security/misconfig-types";
import type { ResourceScanResponse, ResourceScanRequest } from "@/lib/security/resource-types";
import type {
  TestPlan,
  PlannedTest,
  ApiInventory,
  ManualEndpointDefinition,
  UrlDiscoveryResult,
  ConnectivityCheckResult,
} from "@/lib/domains/types";
import { FIXTURE_A_LIBRARY_SPEC } from "@/lib/discovery/presets";

// Sub-components
import { HeaderBar } from "./components/HeaderBar";
import { WorkflowStepper } from "./components/WorkflowStepper";
import { DiscoverySection } from "./components/DiscoverySection";
import { FunctionalSection } from "./components/FunctionalSection";
import { ContractSection } from "./components/ContractSection";
import { SecuritySection } from "./components/SecuritySection";
import { ReportsSection } from "./components/ReportsSection";

export default function AuditPage() {
  // Navigation & Target Configuration
  const [activeTab, setActiveTab] = useState<
    "discovery" | "functional" | "contract" | "security" | "reports"
  >("discovery");
  const [baseUrl, setBaseUrl] = useState("http://localhost:3001");
  const [activeDemoFixtureName, setActiveDemoFixtureName] = useState<string | null>("Library Management (Phase 3A/3B)");

  // Pre-flight Connectivity State
  const [connectivity, setConnectivity] = useState<ConnectivityCheckResult | null>(null);
  const [checkingConnectivity, setCheckingConnectivity] = useState(false);

  // ─────────────────────────────────────────────────────────────────────────────
  // A. API DISCOVERY STATE
  // ─────────────────────────────────────────────────────────────────────────────
  const [discoveryMode, setDiscoveryMode] = useState<"import" | "url" | "manual">("import");
  const [specInput, setSpecInput] = useState<string>(FIXTURE_A_LIBRARY_SPEC);
  const [specSummary, setSpecSummary] = useState<OpenApiSpecSummary | null>(null);
  const [apiInventory, setApiInventory] = useState<ApiInventory | null>(null);
  const [parseLoading, setParseLoading] = useState(false);
  const [parseError, setParseError] = useState("");

  // URL probe mode
  const [probeBaseUrl, setProbeBaseUrl] = useState("http://localhost:3001");
  const [probeLoading, setProbeLoading] = useState(false);
  const [probeResult, setProbeResult] = useState<UrlDiscoveryResult | null>(null);

  // Manual endpoint modeling
  const [manualTitle, setManualTitle] = useState("Custom Student API");
  const [manualEndpoints, setManualEndpoints] = useState<ManualEndpointDefinition[]>([
    {
      id: "ep-1",
      path: "/api/students",
      method: "GET",
      summary: "List all students",
      parameters: [],
      expectedStatus: 200,
    },
    {
      id: "ep-2",
      path: "/api/students",
      method: "POST",
      summary: "Create a student",
      parameters: [],
      requestBody: {
        contentType: "application/json",
        sampleBody: { name: "Alice", email: "alice@example.com" },
      },
      expectedStatus: 201,
    },
  ]);

  // ─────────────────────────────────────────────────────────────────────────────
  // B. FUNCTIONAL TESTING STATE (PHASE 3A)
  // ─────────────────────────────────────────────────────────────────────────────
  const [functionalTab, setFunctionalTab] = useState<"suite" | "single">("suite");
  const [suiteTests, setSuiteTests] = useState<TestCase[]>(LIBRARY_API_PRESET);
  const [suiteRunning, setSuiteRunning] = useState(false);
  const [suiteResponse, setSuiteResponse] = useState<TestSuiteResponse | null>(null);
  const [selectedResult, setSelectedResult] = useState<TestResult | null>(null);

  // Single test builder
  const [singleMethod, setSingleMethod] = useState<HttpMethod>("GET");
  const [singleEndpoint, setSingleEndpoint] = useState("/health");
  const [singleExpectedStatus, setSingleExpectedStatus] = useState<number>(200);
  const [singleBody, setSingleBody] = useState("");
  const [singleHeaders, setSingleHeaders] = useState<Array<{ key: string; value: string }>>([]);
  const [singleAssertions, setSingleAssertions] = useState<AssertionRule[]>([]);
  const [singleRunning, setSingleRunning] = useState(false);
  const [singleResult, setSingleResult] = useState<TestResult | null>(null);
  const [singleError, setSingleError] = useState("");

  // ─────────────────────────────────────────────────────────────────────────────
  // C. CONTRACT TESTING & PLANNING STATE (PHASE 3B)
  // ─────────────────────────────────────────────────────────────────────────────
  const [testPlan, setTestPlan] = useState<TestPlan | null>(null);
  const [planLoading, setPlanLoading] = useState(false);
  const [selectedOpIds, setSelectedOpIds] = useState<string[]>([]);
  const [contractFixtures, setContractFixtures] = useState<Record<string, any>>({
    "post-books": {
      body: {
        title: "The Pragmatic Programmer",
        author: "Andy Hunt & Dave Thomas",
        isbn: "978-0201616224",
        category: "Programming",
        publishedYear: 1999,
        available: true,
      },
      confirmedDestructive: false,
    },
    "put-books-id": {
      pathParams: { id: "1" },
      body: {
        title: "The Pragmatic Programmer (Updated)",
        author: "Andy Hunt & Dave Thomas",
        category: "Programming",
        publishedYear: 2019,
        available: true,
      },
      confirmedDestructive: false,
    },
    "delete-books-id": {
      pathParams: { id: "1" },
      confirmedDestructive: true,
    },
  });
  const [authorizedToScan, setAuthorizedToScan] = useState(true);
  const [allowDestructive, setAllowDestructive] = useState(false);
  const [contractRunning, setContractRunning] = useState(false);
  const [contractResponse, setContractResponse] = useState<ContractTestSuiteResponse | null>(null);

  // ─────────────────────────────────────────────────────────────────────────────
  // D. AUTH, AUTHZ & INPUT SECURITY TESTING STATE (PHASE 3C-A, 3C-B & 3D-A)
  // ─────────────────────────────────────────────────────────────────────────────
  const [authTestResponse, setAuthTestResponse] = useState<AuthTestSuiteResponse | null>(null);
  const [authTestingRunning, setAuthTestingRunning] = useState(false);
  const [authzTestResponse, setAuthzTestResponse] = useState<AuthzTestSuiteResponse | null>(null);
  const [authzTestingRunning, setAuthzTestingRunning] = useState(false);
  const [inputTestResponse, setInputTestResponse] = useState<InputSecuritySuiteResponse | null>(null);
  const [inputTestingRunning, setInputTestingRunning] = useState(false);
  const [disclosureTestResponse, setDisclosureTestResponse] = useState<DisclosureScanResponse | null>(null);
  const [disclosureTestingRunning, setDisclosureTestingRunning] = useState(false);
  const [misconfigTestResponse, setMisconfigTestResponse] = useState<MisconfigScanResponse | null>(null);
  const [misconfigTestingRunning, setMisconfigTestingRunning] = useState(false);
  const [resourceTestResponse, setResourceTestResponse] = useState<ResourceScanResponse | null>(null);
  const [resourceTestingRunning, setResourceTestingRunning] = useState(false);

  // ─────────────────────────────────────────────────────────────────────────────
  // INITIALIZATION: PARSE INITIAL FIXTURE ON LOAD (OR IMPORTED SPEC FROM FULLSTACK)
  // ─────────────────────────────────────────────────────────────────────────────
  useEffect(() => {
    let importedSpec: string | null = null;
    try {
      if (typeof window !== "undefined") {
        importedSpec = sessionStorage.getItem("apiforge_imported_spec");
        if (importedSpec) {
          sessionStorage.removeItem("apiforge_imported_spec");
        }
      }
    } catch {
      // sessionStorage unavailable
    }

    if (importedSpec) {
      setSpecInput(importedSpec);
      setActiveDemoFixtureName(null);
      handleParseSpec(importedSpec);
    } else {
      handleParseSpec(FIXTURE_A_LIBRARY_SPEC);
    }
  }, []);

  // ─────────────────────────────────────────────────────────────────────────────
  // PRE-FLIGHT CONNECTIVITY CHECK
  // ─────────────────────────────────────────────────────────────────────────────
  const handleCheckConnectivity = async (targetUrl = baseUrl) => {
    setCheckingConnectivity(true);
    try {
      const res = await fetch("/api/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "ping", baseUrl: targetUrl }),
      });
      const data = await res.json();
      if (data.connectivity) {
        setConnectivity(data.connectivity);
      } else {
        setConnectivity({
          reachable: false,
          statusCode: undefined,
          latencyMs: 0,
          error: data.error || "Unknown connectivity check failure",
          friendlyMessage: `Cannot connect to the target API at ${targetUrl}. Check that the API server is running.`,
          checkedAt: new Date().toISOString(),
        });
      }
    } catch (err) {
      setConnectivity({
        reachable: false,
        statusCode: undefined,
        latencyMs: 0,
        error: err instanceof Error ? err.message : String(err),
        friendlyMessage: `Cannot connect to the target API at ${targetUrl}. Network error.`,
        checkedAt: new Date().toISOString(),
      });
    } finally {
      setCheckingConnectivity(false);
    }
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // DISCOVERY ACTIONS
  // ─────────────────────────────────────────────────────────────────────────────
  const handleParseSpec = async (contentToParse?: string) => {
    const content = contentToParse ?? specInput;
    if (!content.trim()) return;

    setParseLoading(true);
    setParseError("");

    try {
      const res = await fetch("/api/contract", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "parse", specContent: content }),
      });
      const data = await res.json();

      if (data.success && data.summary) {
        setSpecSummary(data.summary);
        // Automatically default single endpoint test to active inventory's first endpoint
        if (data.summary.operations && data.summary.operations.length > 0) {
          setSingleEndpoint(data.summary.operations[0].path);
          setSingleMethod(data.summary.operations[0].method);
        }
        // Automatically build API inventory
        setApiInventory({
          title: data.summary.title,
          version: data.summary.version,
          description: data.summary.description,
          mode: discoveryMode === "url" ? "openapi-url" : "openapi-import",
          discoveredAt: new Date().toISOString(),
          servers: data.summary.servers,
          securitySchemes: data.summary.securitySchemes,
          globalSecurity: data.summary.globalSecurity,
          totalPaths: data.summary.totalPaths,
          totalOperations: data.summary.totalOperations,
          operations: data.summary.operations,
        });

        // Generate dynamic test plan
        await handleGeneratePlanInternal(content);
      } else {
        setParseError(data.error || "Failed to parse specification");
      }
    } catch (err) {
      setParseError(err instanceof Error ? err.message : String(err));
    } finally {
      setParseLoading(false);
    }
  };

  const handleProbeUrl = async () => {
    if (!probeBaseUrl.trim()) return;
    setProbeLoading(true);

    try {
      const res = await fetch("/api/contract", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "discover-url", baseUrl: probeBaseUrl }),
      });
      const data = await res.json();
      setProbeResult(data);

      if (data.success && data.rawSpec) {
        setSpecInput(data.rawSpec);
        if (data.specSummary) {
          setSpecSummary(data.specSummary);
          if (data.specSummary.operations && data.specSummary.operations.length > 0) {
            setSingleEndpoint(data.specSummary.operations[0].path);
            setSingleMethod(data.specSummary.operations[0].method);
          }
          setApiInventory(data.inventory);
          await handleGeneratePlanInternal(data.rawSpec);
        }
      }
    } catch (err) {
      setProbeResult({
        success: false,
        baseUrl: probeBaseUrl,
        probes: [],
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setProbeLoading(false);
    }
  };

  const handleManualSubmit = async () => {
    setParseLoading(true);
    setParseError("");

    try {
      const res = await fetch("/api/contract", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "manual",
          apiTitle: manualTitle,
          apiVersion: "1.0.0",
          endpoints: manualEndpoints,
        }),
      });
      const data = await res.json();

      if (data.success && data.summary) {
        setSpecSummary(data.summary);
        if (data.summary.operations && data.summary.operations.length > 0) {
          setSingleEndpoint(data.summary.operations[0].path);
          setSingleMethod(data.summary.operations[0].method);
        }
        setApiInventory(data.inventory);
        if (data.syntheticSpec) {
          setSpecInput(JSON.stringify(data.syntheticSpec, null, 2));
          await handleGeneratePlanInternal(JSON.stringify(data.syntheticSpec, null, 2));
        }
      } else {
        setParseError(data.error || "Failed to model manual endpoints");
      }
    } catch (err) {
      setParseError(err instanceof Error ? err.message : String(err));
    } finally {
      setParseLoading(false);
    }
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // TEST PLAN GENERATION & SELECTION
  // ─────────────────────────────────────────────────────────────────────────────
  const handleGeneratePlanInternal = async (specContent: string) => {
    try {
      setPlanLoading(true);
      const res = await fetch("/api/contract", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "plan", specContent }),
      });
      const data = await res.json();
      if (data.success && data.plan) {
        setTestPlan(data.plan);
        // Default selection: select all safe read-only operations (GET)
        const safeOpIds = (data.plan.tests as PlannedTest[])
          .filter((t) => t.method === "GET")
          .map((t) => t.operationId);
        setSelectedOpIds(Array.from(new Set(safeOpIds)));
      }
    } catch (e) {
      console.error("Test plan generation error:", e);
    } finally {
      setPlanLoading(false);
    }
  };

  const handleGeneratePlan = async () => {
    await handleGeneratePlanInternal(specInput);
  };

  const handleToggleOpSelection = (opId: string) => {
    setSelectedOpIds((prev) =>
      prev.includes(opId) ? prev.filter((id) => id !== opId) : [...prev, opId]
    );
  };

  const handleSelectAllOps = () => {
    if (!specSummary) return;
    setSelectedOpIds(specSummary.operations.map((op) => op.operationId));
  };

  const handleDeselectAllOps = () => {
    setSelectedOpIds([]);
  };

  const handleSelectReadOnlyOnly = () => {
    if (!specSummary) return;
    setSelectedOpIds(
      specSummary.operations.filter((op) => op.isReadOnly).map((op) => op.operationId)
    );
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // FUNCTIONAL TEST EXECUTION (PHASE 3A)
  // ─────────────────────────────────────────────────────────────────────────────
  const handleRunSuite = async () => {
    setSuiteRunning(true);
    setSuiteResponse(null);
    setSelectedResult(null);

    // Run pre-flight ping
    try {
      const pingRes = await fetch("/api/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "ping", baseUrl }),
      });
      const pingData = await pingRes.json();
      if (pingData.connectivity && !pingData.connectivity.reachable) {
        setConnectivity(pingData.connectivity);
        setSuiteResponse({
          success: false,
          summary: {
            total: suiteTests.length,
            passed: 0,
            failed: 0,
            errors: suiteTests.length,
            skipped: 0,
            durationMs: 0,
            startTime: new Date().toISOString(),
            endTime: new Date().toISOString(),
          },
          results: [],
          error: `Pre-flight connectivity check failed: ${pingData.connectivity.friendlyMessage}`,
        });
        setSuiteRunning(false);
        return;
      }
    } catch {
      // If ping check route errors, proceed to suite run to capture detailed error
    }

    try {
      const res = await fetch("/api/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ baseUrl, tests: suiteTests, stopOnFirstFailure: false }),
      });
      const data: TestSuiteResponse = await res.json();
      setSuiteResponse(data);
      if (data.results && data.results.length > 0) {
        setSelectedResult(data.results[0]);
      }
    } catch (err) {
      setSuiteResponse({
        success: false,
        summary: {
          total: suiteTests.length,
          passed: 0,
          failed: 0,
          errors: suiteTests.length,
          skipped: 0,
          durationMs: 0,
          startTime: new Date().toISOString(),
          endTime: new Date().toISOString(),
        },
        results: [],
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setSuiteRunning(false);
    }
  };

  const handleRunSingle = async () => {
    setSingleRunning(true);
    setSingleResult(null);
    setSingleError("");

    try {
      let parsedBody: Record<string, unknown> | unknown[] | string | undefined = undefined;
      if (singleBody.trim()) {
        try {
          parsedBody = JSON.parse(singleBody);
        } catch {
          setSingleError("Invalid JSON in request body");
          setSingleRunning(false);
          return;
        }
      }

      const headersObj: Record<string, string> = {};
      singleHeaders.forEach(({ key, value }) => {
        if (key.trim()) headersObj[key.trim()] = value;
      });

      const singleTestCase: TestCase = {
        id: `single-${Date.now()}`,
        name: `Single Test: ${singleMethod} ${singleEndpoint}`,
        method: singleMethod,
        endpoint: singleEndpoint,
        headers: Object.keys(headersObj).length > 0 ? headersObj : undefined,
        body: parsedBody,
        expectedStatus: singleExpectedStatus,
        assertions: singleAssertions,
        timeoutMs: 5000,
        isDestructive: singleMethod === "DELETE",
      };

      const res = await fetch("/api/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ baseUrl, tests: [singleTestCase] }),
      });
      const data: TestSuiteResponse = await res.json();
      if (data.results && data.results.length > 0) {
        setSingleResult(data.results[0]);
      } else {
        setSingleError(data.error || "No result returned");
      }
    } catch (err) {
      setSingleError(err instanceof Error ? err.message : String(err));
    } finally {
      setSingleRunning(false);
    }
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // CONTRACT TEST EXECUTION (PHASE 3B)
  // ─────────────────────────────────────────────────────────────────────────────
  const handleRunContractTests = async () => {
    if (!specSummary) return;
    if (selectedOpIds.length === 0) {
      alert("Please select at least one operation to test.");
      return;
    }

    setContractRunning(true);
    setContractResponse(null);

    // Pre-flight check
    try {
      const pingRes = await fetch("/api/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "ping", baseUrl }),
      });
      const pingData = await pingRes.json();
      if (pingData.connectivity && !pingData.connectivity.reachable) {
        setConnectivity(pingData.connectivity);
        setContractResponse({
          success: false,
          summary: {
            total: selectedOpIds.length,
            passed: 0,
            failed: 0,
            errors: selectedOpIds.length,
            skipped: 0,
            notTested: 0,
            durationMs: 0,
            startTime: new Date().toISOString(),
            endTime: new Date().toISOString(),
          },
          results: [],
          error: `Pre-flight connectivity check failed: ${pingData.connectivity.friendlyMessage}`,
        });
        setContractRunning(false);
        return;
      }
    } catch {
      // Proceed if ping route throws
    }

    try {
      const res = await fetch("/api/contract", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "test",
          baseUrl,
          specContent: specInput,
          selectedOperations: selectedOpIds,
          fixtures: contractFixtures,
        }),
      });
      const data: ContractTestSuiteResponse = await res.json();
      setContractResponse(data);
    } catch (err) {
      setContractResponse({
        success: false,
        summary: {
          total: selectedOpIds.length,
          passed: 0,
          failed: 0,
          errors: selectedOpIds.length,
          skipped: 0,
          notTested: 0,
          durationMs: 0,
          startTime: new Date().toISOString(),
          endTime: new Date().toISOString(),
        },
        results: [],
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setContractRunning(false);
    }
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // AUTHENTICATION SECURITY TESTING EXECUTION (PHASE 3C-A)
  // ─────────────────────────────────────────────────────────────────────────────
  const handleRunAuthTests = async (request: AuthTestRequest) => {
    setAuthTestingRunning(true);
    try {
      const res = await fetch("/api/security", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "auth-test",
          ...request,
        }),
      });
      const data: AuthTestSuiteResponse = await res.json();
      setAuthTestResponse(data);
    } catch (err) {
      alert("Failed to run authentication tests: " + (err instanceof Error ? err.message : String(err)));
    } finally {
      setAuthTestingRunning(false);
    }
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // AUTHORIZATION & BOLA SECURITY TESTING EXECUTION (PHASE 3C-B)
  // ─────────────────────────────────────────────────────────────────────────────
  const handleRunAuthzTests = async (request: AuthzTestSuiteRequest) => {
    setAuthzTestingRunning(true);
    try {
      const res = await fetch("/api/security", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "authz-test",
          ...request,
        }),
      });
      const data: AuthzTestSuiteResponse = await res.json();
      setAuthzTestResponse(data);
    } catch (err) {
      alert("Failed to run authorization tests: " + (err instanceof Error ? err.message : String(err)));
    } finally {
      setAuthzTestingRunning(false);
    }
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // INJECTION & INPUT SECURITY TESTING EXECUTION (PHASE 3D-A)
  // ─────────────────────────────────────────────────────────────────────────────
  const handleRunInputTests = async (request: InputSecuritySuiteRequest) => {
    setInputTestingRunning(true);
    try {
      const res = await fetch("/api/security", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "input-test",
          ...request,
        }),
      });
      const data: InputSecuritySuiteResponse = await res.json();
      setInputTestResponse(data);
    } catch (err) {
      alert("Failed to run input security tests: " + (err instanceof Error ? err.message : String(err)));
    } finally {
      setInputTestingRunning(false);
    }
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // SENSITIVE DATA & INFORMATION DISCLOSURE TESTING EXECUTION (PHASE 3E-A)
  // ─────────────────────────────────────────────────────────────────────────────
  const handleRunDisclosureTests = async (request: DisclosureScanRequest) => {
    setDisclosureTestingRunning(true);
    try {
      const res = await fetch("/api/security", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "disclosure-test",
          ...request,
        }),
      });
      const data: DisclosureScanResponse = await res.json();
      setDisclosureTestResponse(data);
    } catch (err) {
      alert("Failed to run disclosure security tests: " + (err instanceof Error ? err.message : String(err)));
    } finally {
      setDisclosureTestingRunning(false);
    }
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // SECURITY MISCONFIGURATION TESTING EXECUTION (PHASE 3E-B)
  // ─────────────────────────────────────────────────────────────────────────────
  const handleRunMisconfigTests = async (request: MisconfigScanRequest) => {
    setMisconfigTestingRunning(true);
    try {
      const res = await fetch("/api/security", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "misconfig-test",
          ...request,
        }),
      });
      const data: MisconfigScanResponse = await res.json();
      setMisconfigTestResponse(data);
    } catch (err) {
      alert("Failed to run security misconfiguration scan: " + (err instanceof Error ? err.message : String(err)));
    } finally {
      setMisconfigTestingRunning(false);
    }
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // RESOURCE CONSUMPTION TESTING EXECUTION (PHASE 3F)
  // ─────────────────────────────────────────────────────────────────────────────
  const handleRunResourceTests = async (request: ResourceScanRequest) => {
    setResourceTestingRunning(true);
    try {
      const res = await fetch("/api/security", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "resource-test",
          ...request,
        }),
      });
      const data: ResourceScanResponse = await res.json();
      setResourceTestResponse(data);
    } catch (err) {
      alert("Failed to run resource consumption scan: " + (err instanceof Error ? err.message : String(err)));
    } finally {
      setResourceTestingRunning(false);
    }
  };

  const handleCancelResourceTests = async (token: string) => {
    try {
      await fetch("/api/security", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "resource-cancel",
          cancellationToken: token,
        }),
      });
    } catch (err) {
      console.error("Failed to cancel resource scan:", err);
    }
  };

  // ─────────────────────────────────────────────────────────────────────────────
  // PRESET LOADERS
  // ─────────────────────────────────────────────────────────────────────────────
  const handleLoadSpecPreset = (name: string, content: string) => {
    setActiveDemoFixtureName(name);
    setSpecInput(content);
    setDiscoveryMode("import");
    handleParseSpec(content);
  };

  const handleLoadFunctionalPreset = (name: string, tests: TestCase[]) => {
    setActiveDemoFixtureName(name);
    setSuiteTests(tests);
    setActiveTab("functional");
  };

  return (
    <div className="min-h-screen bg-[#090D18] text-[#F8FAFC] flex flex-col">
      {/* Top Navigation & Target Configuration Header */}
      <div className="max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 pt-6 pb-2">
        <HeaderBar
          baseUrl={baseUrl}
          onBaseUrlChange={setBaseUrl}
          connectivity={connectivity}
          checkingConnectivity={checkingConnectivity}
          onCheckConnectivity={() => handleCheckConnectivity()}
          activeDemoFixtureName={activeDemoFixtureName}
          onLoadSpecPreset={handleLoadSpecPreset}
          onLoadFunctionalPreset={handleLoadFunctionalPreset}
        />

        {/* ── 9-STEP WORKFLOW STEPPER ───────────────────────────────────────── */}
        <WorkflowStepper
          activeTab={activeTab}
          onNavigateTab={(tab) => setActiveTab(tab)}
          hasInventory={Boolean(specSummary || apiInventory)}
          hasPlan={Boolean(testPlan)}
          hasFixtures={Boolean(testPlan && (testPlan.summary.needsFixture === 0 || Object.keys(contractFixtures).length > 0))}
          hasSelectedDomains={Boolean(testPlan && testPlan.tests.length > 0)}
          hasReviewedRequests={Boolean(selectedOpIds.length > 0 || suiteTests.length > 0)}
          isAuthorized={Boolean(authorizedToScan)}
          hasRunTests={Boolean(suiteResponse || contractResponse || authTestResponse || authzTestResponse || inputTestResponse || disclosureTestResponse || misconfigTestResponse || resourceTestResponse)}
          hasEvidence={Boolean(
            (authTestResponse && authTestResponse.results.length > 0) ||
            (authzTestResponse && authzTestResponse.results.length > 0) ||
            (inputTestResponse && inputTestResponse.findings.length > 0) ||
            (disclosureTestResponse && disclosureTestResponse.findings.length > 0) ||
            (misconfigTestResponse && misconfigTestResponse.findings.length > 0) ||
            (resourceTestResponse && resourceTestResponse.findings.length > 0) ||
            (contractResponse && contractResponse.results.length > 0)
          )}
        />

        {/* ── 5 PRIMARY DOMAIN SECTION TABS ─────────────────────────────────── */}
        <div className="flex items-center gap-2 mt-4 border-b border-[#263247] pb-2.5 overflow-x-auto">
          <button
            onClick={() => setActiveTab("discovery")}
            className={`px-4 py-2 rounded-lg text-xs font-semibold tracking-wide transition-colors flex items-center gap-2 whitespace-nowrap ${
              activeTab === "discovery"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <Layers className="w-4 h-4" />
            1. API Discovery
            {specSummary && (
              <span className="px-1.5 py-0.5 rounded-full bg-[#090D18]/70 text-[#22D3EE] text-[10px] font-mono border border-[#263247]">
                {specSummary.totalOperations} ops
              </span>
            )}
          </button>

          <button
            onClick={() => setActiveTab("functional")}
            className={`px-4 py-2 rounded-lg text-xs font-semibold tracking-wide transition-colors flex items-center gap-2 whitespace-nowrap ${
              activeTab === "functional"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <CheckCircle2 className="w-4 h-4" />
            2. Functional Testing
          </button>

          <button
            onClick={() => setActiveTab("contract")}
            className={`px-4 py-2 rounded-lg text-xs font-semibold tracking-wide transition-colors flex items-center gap-2 whitespace-nowrap ${
              activeTab === "contract"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <FileCode2 className="w-4 h-4" />
            3. Contract Testing
          </button>

          <button
            onClick={() => setActiveTab("security")}
            className={`px-4 py-2 rounded-lg text-xs font-semibold tracking-wide transition-colors flex items-center gap-2 whitespace-nowrap ${
              activeTab === "security"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <ShieldAlert className="w-4 h-4 text-[#22D3EE]" />
            4. Security Scanner
          </button>

          <button
            onClick={() => setActiveTab("reports")}
            className={`px-4 py-2 rounded-lg text-xs font-semibold tracking-wide transition-colors flex items-center gap-2 whitespace-nowrap ${
              activeTab === "reports"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <FileText className="w-4 h-4 text-[#22C55E]" />
            5. Reports
            {contractResponse && (
              <span className="w-2 h-2 rounded-full bg-[#22C55E]" />
            )}
          </button>
        </div>
      </div>

      {/* ── TAB CONTENT ───────────────────────────────────────────────────────── */}
      <main className="max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 flex-1">
        {/* TAB A: API DISCOVERY */}
        {activeTab === "discovery" && (
          <DiscoverySection
            discoveryMode={discoveryMode}
            onSelectMode={setDiscoveryMode}
            specInput={specInput}
            onSpecInputChange={setSpecInput}
            specSummary={specSummary}
            apiInventory={apiInventory}
            parseLoading={parseLoading}
            parseError={parseError}
            onParseSpec={handleParseSpec}
            probeBaseUrl={probeBaseUrl}
            onProbeBaseUrlChange={setProbeBaseUrl}
            probeLoading={probeLoading}
            probeResult={probeResult}
            onProbeUrl={handleProbeUrl}
            manualTitle={manualTitle}
            onManualTitleChange={setManualTitle}
            manualEndpoints={manualEndpoints}
            onManualEndpointsChange={setManualEndpoints}
            onManualSubmit={handleManualSubmit}
            onNavigateToContract={() => setActiveTab("contract")}
          />
        )}

        {/* TAB B: FUNCTIONAL TESTING (PHASE 3A) */}
        {activeTab === "functional" && (
          <FunctionalSection
            functionalTab={functionalTab}
            onSelectTab={setFunctionalTab}
            suiteTests={suiteTests}
            onSuiteTestsChange={setSuiteTests}
            suiteRunning={suiteRunning}
            suiteResponse={suiteResponse}
            onRunSuite={handleRunSuite}
            selectedResult={selectedResult}
            onSelectResult={setSelectedResult}
            singleMethod={singleMethod}
            onSingleMethodChange={setSingleMethod}
            singleEndpoint={singleEndpoint}
            onSingleEndpointChange={setSingleEndpoint}
            singleExpectedStatus={singleExpectedStatus}
            onSingleExpectedStatusChange={setSingleExpectedStatus}
            singleBody={singleBody}
            onSingleBodyChange={setSingleBody}
            singleHeaders={singleHeaders}
            onSingleHeadersChange={setSingleHeaders}
            singleAssertions={singleAssertions}
            onSingleAssertionsChange={setSingleAssertions}
            singleRunning={singleRunning}
            singleResult={singleResult}
            singleError={singleError}
            onRunSingle={handleRunSingle}
          />
        )}

        {/* TAB C: CONTRACT TESTING (PHASE 3B) */}
        {activeTab === "contract" && (
          <ContractSection
            specSummary={specSummary}
            testPlan={testPlan}
            planLoading={planLoading}
            onGeneratePlan={handleGeneratePlan}
            selectedOpIds={selectedOpIds}
            onToggleOpSelection={handleToggleOpSelection}
            onSelectAllOps={handleSelectAllOps}
            onDeselectAllOps={handleDeselectAllOps}
            onSelectReadOnlyOnly={handleSelectReadOnlyOnly}
            contractFixtures={contractFixtures}
            onContractFixturesChange={setContractFixtures}
            authorizedToScan={authorizedToScan}
            onAuthorizedToScanChange={setAuthorizedToScan}
            allowDestructive={allowDestructive}
            onAllowDestructiveChange={setAllowDestructive}
            contractRunning={contractRunning}
            contractResponse={contractResponse}
            onRunContractTests={handleRunContractTests}
            onNavigateToDiscovery={() => setActiveTab("discovery")}
          />
        )}

        {/* TAB D: SECURITY SCANNER (PHASE 3D-A ACTIVE) */}
        {activeTab === "security" && (
          <SecuritySection
            testPlan={testPlan}
            specSummary={specSummary}
            baseUrl={baseUrl}
            authTestResponse={authTestResponse}
            onRunAuthTests={handleRunAuthTests}
            authTestingRunning={authTestingRunning}
            authzTestResponse={authzTestResponse}
            onRunAuthzTests={handleRunAuthzTests}
            authzTestingRunning={authzTestingRunning}
            inputTestResponse={inputTestResponse}
            onRunInputTests={handleRunInputTests}
            inputTestingRunning={inputTestingRunning}
            disclosureTestResponse={disclosureTestResponse}
            onRunDisclosureTests={handleRunDisclosureTests}
            disclosureTestingRunning={disclosureTestingRunning}
            misconfigTestResponse={misconfigTestResponse}
            onRunMisconfigTests={handleRunMisconfigTests}
            misconfigTestingRunning={misconfigTestingRunning}
            resourceTestResponse={resourceTestResponse}
            onRunResourceTests={handleRunResourceTests}
            onCancelResourceTests={handleCancelResourceTests}
            resourceTestingRunning={resourceTestingRunning}
            onNavigateToDiscovery={() => setActiveTab("discovery")}
          />
        )}

        {/* TAB E: COMPREHENSIVE REPORTS */}
        {activeTab === "reports" && (
          <ReportsSection
            targetBaseUrl={baseUrl}
            specSummary={specSummary}
            contractResponse={contractResponse}
            functionalResponse={suiteResponse}
            testPlan={testPlan}
            authTestResponse={authTestResponse}
            authzTestResponse={authzTestResponse}
            inputTestResponse={inputTestResponse}
            disclosureTestResponse={disclosureTestResponse}
            misconfigTestResponse={misconfigTestResponse}
            resourceTestResponse={resourceTestResponse}
            onNavigateToTab={(tab) => setActiveTab(tab)}
          />
        )}
      </main>
    </div>
  );
}
