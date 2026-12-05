"use client";

import React, { useState } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  Lock,
  Users,
  Terminal,
  Database,
  FileCode,
  Gauge,
  Activity,
  AlertTriangle,
  Info,
  CheckCircle2,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Search,
  Play,
  Key,
  Eye,
  EyeOff,
  CheckSquare,
  Square,
  Clock,
  Check,
  XCircle,
  Plus,
  Trash2,
  Sparkles,
  Layers,
} from "lucide-react";
import { TESTING_DOMAINS } from "@/lib/domains/registry";
import type { SecurityTestOpportunity, TestPlan } from "@/lib/discovery/types";
import type { OpenApiSpecSummary, DiscoveredOperation } from "@/lib/contract/types";
import type {
  AuthTestRequest,
  AuthTestTarget,
  AuthTestResult,
  AuthTestSuiteResponse,
  AuthScheme,
  ApiKeyLocation,
  TestIdentity,
  AuthTestType,
} from "@/lib/security/types";
import type {
  AuthzTestSuiteRequest,
  AuthzTestSuiteResponse,
  AuthzTestResult,
  ResourceOwnershipMapping,
  FunctionLevelTarget,
  PropertyLevelTarget,
} from "@/lib/security/authz-types";
import type {
  InputSecuritySuiteRequest,
  InputSecuritySuiteResponse,
} from "@/lib/security/input-types";
import type {
  DisclosureScanRequest,
  DisclosureScanResponse,
} from "@/lib/security/disclosure-types";
import type {
  MisconfigScanRequest,
  MisconfigScanResponse,
} from "@/lib/security/misconfig-types";
import type {
  ResourceScanRequest,
  ResourceScanResponse,
} from "@/lib/security/resource-types";
import { InputScannerSubTab } from "./InputScannerSubTab";
import { DisclosureScannerSubTab } from "./DisclosureScannerSubTab";
import MisconfigurationScannerSubTab from "./MisconfigurationScannerSubTab";
import ResourceConsumptionScannerSubTab from "./ResourceConsumptionScannerSubTab";
import {
  MethodBadge,
  OriginBadge,
  AuthVerdictBadge,
  AuthzVerdictBadge,
  SeverityBadge,
} from "./Badges";
import type { HttpMethod } from "@/lib/tester/types";

interface SecuritySectionProps {
  testPlan: TestPlan | null;
  specSummary: OpenApiSpecSummary | null;
  baseUrl: string;
  authTestResponse: AuthTestSuiteResponse | null;
  onRunAuthTests: (request: AuthTestRequest) => Promise<void>;
  authTestingRunning: boolean;
  authzTestResponse?: AuthzTestSuiteResponse | null;
  onRunAuthzTests?: (request: AuthzTestSuiteRequest) => Promise<void>;
  authzTestingRunning?: boolean;
  inputTestResponse?: InputSecuritySuiteResponse | null;
  onRunInputTests?: (request: InputSecuritySuiteRequest) => Promise<void>;
  inputTestingRunning?: boolean;
  disclosureTestResponse?: DisclosureScanResponse | null;
  onRunDisclosureTests?: (request: DisclosureScanRequest) => Promise<void>;
  disclosureTestingRunning?: boolean;
  misconfigTestResponse?: MisconfigScanResponse | null;
  onRunMisconfigTests?: (request: MisconfigScanRequest) => Promise<void>;
  misconfigTestingRunning?: boolean;
  resourceTestResponse?: ResourceScanResponse | null;
  onRunResourceTests?: (request: ResourceScanRequest) => Promise<void>;
  onCancelResourceTests?: (token: string) => Promise<void>;
  resourceTestingRunning?: boolean;
  onNavigateToDiscovery?: () => void;
}

export function SecuritySection({
  testPlan,
  specSummary,
  baseUrl,
  authTestResponse,
  onRunAuthTests,
  authTestingRunning,
  authzTestResponse,
  onRunAuthzTests,
  authzTestingRunning = false,
  inputTestResponse,
  onRunInputTests,
  inputTestingRunning = false,
  disclosureTestResponse,
  onRunDisclosureTests,
  disclosureTestingRunning = false,
  misconfigTestResponse,
  onRunMisconfigTests,
  misconfigTestingRunning = false,
  resourceTestResponse,
  onRunResourceTests,
  onCancelResourceTests,
  resourceTestingRunning = false,
  onNavigateToDiscovery,
}: SecuritySectionProps) {
  const [subTab, setSubTab] = useState<
    "resource-scanner" | "misconfig-scanner" | "disclosure-scanner" | "input-scanner" | "authz-scanner" | "auth-scanner" | "domains" | "candidates"
  >("resource-scanner");
  const [selectedDomainId, setSelectedDomainId] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [expandedOpportunity, setExpandedOpportunity] = useState<string | null>(null);
  const [expandedResult, setExpandedResult] = useState<string | null>(null);
  const [expandedAuthzResult, setExpandedAuthzResult] = useState<string | null>(null);

  // ─────────────────────────────────────────────────────────────────────────────
  // PHASE 3C-A: AUTHENTICATION STATE
  // ─────────────────────────────────────────────────────────────────────────────
  const [identityName, setIdentityName] = useState("Primary Authorized Account");
  const [authScheme, setAuthScheme] = useState<AuthScheme>("bearer");
  const [showSecret, setShowSecret] = useState(false);
  const [bearerToken, setBearerToken] = useState("valid-test-token-xyz123");
  const [apiKeyLocation, setApiKeyLocation] = useState<ApiKeyLocation>("header");
  const [apiKeyParamName, setApiKeyParamName] = useState("X-API-Key");
  const [apiKeyValue, setApiKeyValue] = useState("sample-api-key-test");
  const [basicUser, setBasicUser] = useState("testuser");
  const [basicPass, setBasicPass] = useState("testpassword123");
  const [cookieName, setCookieName] = useState("session_id");
  const [cookieValue, setCookieValue] = useState("sess-abc-123-xyz");

  const operations = specSummary?.operations || [];
  const securedOperations = operations.filter((op) => op.security && op.security.length > 0);
  const [selectedOpIds, setSelectedOpIds] = useState<string[]>(() => {
    if (securedOperations.length > 0) return securedOperations.map((op) => op.operationId);
    return operations.map((op) => op.operationId);
  });
  const [testMissingCreds, setTestMissingCreds] = useState(true);
  const [testInvalidCreds, setTestInvalidCreds] = useState(true);

  // ─────────────────────────────────────────────────────────────────────────────
  // PHASE 3C-B: AUTHORIZATION & BOLA STATE
  // ─────────────────────────────────────────────────────────────────────────────
  // User A Identity (Tenant 1)
  const [userA_Name, setUserA_Name] = useState("Tenant A (Alice)");
  const [userA_Token, setUserA_Token] = useState("token_user_a_123");
  const [userA_Scheme, setUserA_Scheme] = useState<AuthScheme>("bearer");

  // User B Identity (Tenant 2)
  const [userB_Name, setUserB_Name] = useState("Tenant B (Bob)");
  const [userB_Token, setUserB_Token] = useState("token_user_b_456");
  const [userB_Scheme, setUserB_Scheme] = useState<AuthScheme>("bearer");

  // Administrator Identity (Optional for BFLA)
  const [includeAdmin, setIncludeAdmin] = useState(true);
  const [adminName, setAdminName] = useState("System Administrator");
  const [adminToken, setAdminToken] = useState("token_admin_super_789");
  const [adminScheme, setAdminScheme] = useState<AuthScheme>("bearer");

  // Test category toggles
  const [runBola, setRunBola] = useState(true);
  const [runBfla, setRunBfla] = useState(true);
  const [runBopla, setRunBopla] = useState(true);

  // Auto-populate helper for BOLA targets from arbitrary operations
  const deriveBolaTargets = (ops: DiscoveredOperation[]): ResourceOwnershipMapping[] => {
    const detected: ResourceOwnershipMapping[] = [];
    for (const op of ops) {
      const pathParam = op.parameters.find((p: any) => p.in === "path") || 
        (op.path.includes("{") ? { name: op.path.match(/\{([a-zA-Z0-9_-]+)\}/)?.[1] || "id", schema: {} } : undefined);
      
      if (pathParam) {
        const paramName = pathParam.name;
        const schema = (pathParam as any).schema || {};
        const isUuid = schema.format === "uuid" || paramName.toLowerCase().includes("uuid");
        const isNum = schema.type === "integer" || schema.type === "number";
        
        const userA = isUuid ? "10000000-0000-0000-0000-000000000001" : isNum ? "101" : "tenant-a-res-1";
        const userB = isUuid ? "10000000-0000-0000-0000-000000000002" : isNum ? "102" : "tenant-b-res-2";
        const segments = op.path.split("/").filter(Boolean);
        const resourceName = segments[segments.length - 2] || segments[0] || "resource";

        detected.push({
          id: `bola-${op.operationId}`,
          resourceName,
          pathPattern: op.path,
          method: op.method,
          userA_ResourceId: userA,
          userB_ResourceId: userB,
          expectedPolicy: "OWNER_ONLY",
          sampleBody: op.requestBody?.sampleBody,
        });
        if (detected.length >= 6) break;
      }
    }
    return detected;
  };

  // Auto-populate helper for BFLA targets
  const deriveBflaTargets = (ops: DiscoveredOperation[]): FunctionLevelTarget[] => {
    const detected: FunctionLevelTarget[] = [];
    for (const op of ops) {
      const lower = op.path.toLowerCase();
      if (lower.includes("admin") || lower.includes("manage") || lower.includes("system") || lower.includes("telemetry") || lower.includes("roles")) {
        detected.push({
          id: `bfla-${op.operationId}`,
          operationId: op.operationId,
          name: op.summary || `Restricted ${op.method} ${op.path}`,
          path: op.path,
          method: op.method,
          requiredRole: "admin",
          description: `Privileged function detected from endpoint: ${op.path}`,
          sampleBody: op.requestBody?.sampleBody,
        });
        if (detected.length >= 3) break;
      }
    }
    return detected;
  };

  // Auto-populate helper for BOPLA targets
  const deriveBoplaTargets = (ops: DiscoveredOperation[]): PropertyLevelTarget[] => {
    const detected: PropertyLevelTarget[] = [];
    const sensitiveKeys = ["role", "roles", "is_admin", "isAdmin", "admin", "permissions", "privilege", "balance", "credit", "status"];
    for (const op of ops) {
      if (["POST", "PUT", "PATCH"].includes(op.method) && op.requestBody?.schema) {
        const props = ((op.requestBody.schema as any)?.properties || {}) as Record<string, any>;
        const matched = Object.keys(props).filter((k) =>
          sensitiveKeys.some((s) => k.toLowerCase() === s.toLowerCase())
        );
        if (matched.length > 0) {
          const tampered: Record<string, unknown> = {};
          for (const k of matched) {
            tampered[k] = props[k]?.type === "boolean" ? true : "admin";
          }
          detected.push({
            id: `bopla-${op.operationId}`,
            operationId: op.operationId,
            name: op.summary || `Property Mutation on ${op.path}`,
            path: op.path,
            method: op.method,
            protectedProperties: matched,
            tamperedPayload: tampered,
            verificationPath: op.path,
            confirmedMutationApproved: false,
          });
          if (detected.length >= 3) break;
        }
      }
    }
    return detected;
  };

  // Dynamic BOLA, BFLA, BOPLA Target Mappings
  const [bolaTargets, setBolaTargets] = useState<ResourceOwnershipMapping[]>(() => {
    const initial = deriveBolaTargets(operations);
    if (initial.length > 0) return initial;
    return [
      {
        id: "bola-template",
        resourceName: "resource",
        pathPattern: "/api/items/{id}",
        method: "GET",
        userA_ResourceId: "101",
        userB_ResourceId: "102",
        expectedPolicy: "OWNER_ONLY",
      },
    ];
  });

  const [bflaTargets, setBflaTargets] = useState<FunctionLevelTarget[]>(() => {
    const initial = deriveBflaTargets(operations);
    if (initial.length > 0) return initial;
    return [
      {
        id: "bfla-template",
        operationId: "admin-metrics",
        name: "Restricted Administrative Function",
        path: "/api/admin/metrics",
        method: "GET",
        requiredRole: "admin",
        description: "Restricted system endpoint accessible only to privileged role",
      },
    ];
  });

  const [boplaTargets, setBoplaTargets] = useState<PropertyLevelTarget[]>(() => {
    const initial = deriveBoplaTargets(operations);
    if (initial.length > 0) return initial;
    return [
      {
        id: "bopla-template",
        operationId: "update-profile",
        name: "Property-Level Mutation Check",
        path: "/api/profile",
        method: "PATCH",
        protectedProperties: ["role", "is_admin"],
        tamperedPayload: { role: "admin", is_admin: true },
        verificationPath: "/api/profile",
        confirmedMutationApproved: false,
      },
    ];
  });

  const securityDomains = TESTING_DOMAINS.filter((d) => d.category === "security");
  const opportunities: SecurityTestOpportunity[] = testPlan?.securityOpportunities || [];

  // Auto-populate BOLA targets from discovered operations with path parameters
  const handleAutoPopulateBolaTargets = () => {
    const detected = deriveBolaTargets(operations);
    if (detected.length > 0) {
      setBolaTargets(detected);
    } else {
      alert("No operations with path parameters (e.g. {id}, {orderId}) found in the active specification.");
    }
  };

  const handleAddCustomBolaTarget = () => {
    setBolaTargets((prev) => [
      ...prev,
      {
        id: `bola-custom-${Date.now()}`,
        resourceName: "resource",
        pathPattern: "/api/resource/{id}",
        method: "GET",
        userA_ResourceId: "101",
        userB_ResourceId: "102",
        expectedPolicy: "OWNER_ONLY",
      },
    ]);
  };

  const handleRemoveBolaTarget = (id: string) => {
    setBolaTargets((prev) => prev.filter((t) => t.id !== id));
  };

  // Execute Phase 3C-B Authorization Suite
  const handleExecuteAuthzScan = async () => {
    if (!onRunAuthzTests) {
      alert("Authorization testing runner not attached.");
      return;
    }

    if (!userA_Token.trim() || !userB_Token.trim()) {
      alert("Both User A and User B credentials must be supplied for differential testing.");
      return;
    }

    const identityA: TestIdentity = {
      id: "user-a",
      name: userA_Name,
      credential: { scheme: userA_Scheme, token: userA_Token } as any,
    };

    const identityB: TestIdentity = {
      id: "user-b",
      name: userB_Name,
      credential: { scheme: userB_Scheme, token: userB_Token } as any,
    };

    let adminIdentity: TestIdentity | undefined;
    if (includeAdmin && adminToken.trim()) {
      adminIdentity = {
        id: "admin",
        name: adminName,
        credential: { scheme: adminScheme, token: adminToken } as any,
      };
    }

    const request: AuthzTestSuiteRequest = {
      baseUrl,
      identityA,
      identityB,
      adminIdentity,
      runBolaTests: runBola,
      runBflaTests: runBfla,
      runBoplaTests: runBopla,
      bolaTargets: runBola ? bolaTargets : [],
      bflaTargets: runBfla ? bflaTargets : [],
      boplaTargets: runBopla ? boplaTargets : [],
      timeoutMs: 5000,
    };

    await onRunAuthzTests(request);
  };

  // Execute Phase 3C-A Authentication Scan
  const handleExecuteAuthScan = async () => {
    if (selectedOpIds.length === 0) {
      alert("Please select at least one target endpoint to test.");
      return;
    }

    const testTypes: AuthTestType[] = [];
    if (testMissingCreds) testTypes.push("missing-credentials");
    if (testInvalidCreds) testTypes.push("invalid-credentials");

    if (testTypes.length === 0) {
      alert("Please select at least one authentication test check to run.");
      return;
    }

    let credential: any;
    if (authScheme === "bearer") {
      credential = { scheme: "bearer", token: bearerToken };
    } else if (authScheme === "apiKey") {
      credential = {
        scheme: "apiKey",
        location: apiKeyLocation,
        paramName: apiKeyParamName,
        value: apiKeyValue,
      };
    } else if (authScheme === "basic") {
      credential = { scheme: "basic", username: basicUser, password: basicPass };
    } else if (authScheme === "cookie") {
      credential = { scheme: "cookie", cookieName, cookieValue };
    }

    const identity: TestIdentity = {
      id: "identity-1",
      name: identityName,
      credential,
    };

    const targets: AuthTestTarget[] = operations
      .filter((op) => selectedOpIds.includes(op.operationId))
      .map((op) => {
        const pathParams: Record<string, string | number> = {};
        for (const p of op.parameters.filter((param) => param.in === "path")) {
          pathParams[p.name] = (p.example !== undefined ? p.example : "1") as string | number;
        }

        return {
          operationId: op.operationId,
          method: op.method,
          path: op.path,
          pathParams: Object.keys(pathParams).length > 0 ? pathParams : undefined,
          body: op.requestBody?.sampleBody,
        };
      });

    await onRunAuthTests({
      baseUrl,
      targets,
      identity,
      tests: testTypes,
      timeoutMs: 5000,
    });
  };

  const confirmedAuthVulns = authTestResponse?.summary.vulnerable || 0;
  const confirmedAuthzVulns = authzTestResponse?.summary.confirmed || 0;
  const confirmedInputVulns = inputTestResponse?.summary.confirmed || 0;
  const confirmedDisclosureVulns = disclosureTestResponse?.summary.confirmedUnauthorized || 0;
  const confirmedMisconfigVulns = misconfigTestResponse?.summary.confirmedVulnerabilities || 0;
  const confirmedResourceVulns = resourceTestResponse?.summary.confirmedVulnerabilities || 0;

  const totalConfirmedVulns =
    confirmedAuthVulns +
    confirmedAuthzVulns +
    confirmedInputVulns +
    confirmedDisclosureVulns +
    confirmedMisconfigVulns +
    confirmedResourceVulns;

  const totalExecutedChecks =
    (authTestResponse?.results.length || 0) +
    (authzTestResponse?.results.length || 0) +
    (inputTestResponse?.summary.totalChecks || 0) +
    (disclosureTestResponse?.summary.totalChecks || 0) +
    (misconfigTestResponse?.summary.totalChecks || 0) +
    (resourceTestResponse?.summary.totalExecutedChecks || 0);

  const totalPlannedChecks =
    (authTestResponse?.results.length || 0) +
    (authzTestResponse?.results.length || 0) +
    (inputTestResponse?.summary.totalChecks || 0) +
    (disclosureTestResponse?.summary.totalChecks || 0) +
    (misconfigTestResponse?.summary.totalChecks || 0) +
    (resourceTestResponse?.summary.totalPlannedChecks || 0);

  const totalSuspicious =
    (authzTestResponse?.summary.potential || 0) +
    (inputTestResponse?.summary.potential || 0) +
    (disclosureTestResponse?.summary.sensitiveIndicators || 0) +
    (misconfigTestResponse?.summary.suspiciousIndicators || 0) +
    (resourceTestResponse?.summary.suspiciousIndicators || 0);

  const totalRecommendations =
    (misconfigTestResponse?.summary.recommendations || 0) +
    (resourceTestResponse?.summary.recommendations || 0);

  const totalSkipped =
    (inputTestResponse?.summary.needsFixture || 0) +
    (resourceTestResponse?.summary.metrics.requestsSkipped || 0);

  return (
    <div className="space-y-6">
      {/* ── CONSOLIDATED SECURITY METRICS BAR ──────────────────────────────── */}
      <div className="rounded-xl border border-[#263247] bg-[#111827] p-4 sm:p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-[#22D3EE]" />
              <h2 className="text-sm font-bold text-[#F8FAFC]">
                Automated OWASP API Security Workbench
              </h2>
              <span className="px-2 py-0.5 rounded text-[10px] font-semibold font-mono bg-[#182235] text-[#22D3EE] border border-[#263247]">
                Spec to Code AI
              </span>
            </div>
            <p className="text-xs text-[#94A3B8] mt-1">
              Evidence-based security evaluation with strict SSRF protection, DNS pinning, bounded request budgets, and credential redaction.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
          <div className="rounded-lg border border-[#263247] bg-[#090D18] p-3">
            <span className="block text-[11px] text-[#94A3B8]">Total Checks</span>
            <span className="font-mono text-lg font-bold text-[#F8FAFC]">{totalPlannedChecks}</span>
          </div>
          <div className="rounded-lg border border-[#263247] bg-[#090D18] p-3">
            <span className="block text-[11px] text-[#94A3B8]">Executed Checks</span>
            <span className="font-mono text-lg font-bold text-[#22D3EE]">{totalExecutedChecks}</span>
          </div>
          <div className="rounded-lg border border-[#263247] bg-[#090D18] p-3">
            <span className="block text-[11px] text-[#94A3B8]">Confirmed Vulns</span>
            <span
              className={`font-mono text-lg font-bold ${
                totalConfirmedVulns > 0 ? "text-[#EF4444]" : "text-[#22C55E]"
              }`}
            >
              {totalConfirmedVulns}
            </span>
          </div>
          <div className="rounded-lg border border-[#263247] bg-[#090D18] p-3">
            <span className="block text-[11px] text-[#94A3B8]">Suspicious Indicators</span>
            <span className="font-mono text-lg font-bold text-[#F59E0B]">{totalSuspicious}</span>
          </div>
          <div className="rounded-lg border border-[#263247] bg-[#090D18] p-3">
            <span className="block text-[11px] text-[#94A3B8]">Recommendations</span>
            <span className="font-mono text-lg font-bold text-[#6366F1]">{totalRecommendations}</span>
          </div>
          <div className="rounded-lg border border-[#263247] bg-[#090D18] p-3">
            <span className="block text-[11px] text-[#94A3B8]">Skipped Checks</span>
            <span className="font-mono text-lg font-bold text-[#94A3B8]">{totalSkipped}</span>
          </div>
        </div>
      </div>

      {/* ── SIDEBAR + MAIN SECURITY WORKSPACE ──────────────────────────────── */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <aside className="lg:col-span-3 rounded-xl border border-[#263247] bg-[#111827] p-3 space-y-1.5">
          <span className="block px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]">
            Security Domains
          </span>

          <button
            type="button"
            onClick={() => setSubTab("auth-scanner")}
            className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs font-medium transition-colors text-left ${
              subTab === "auth-scanner"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <span className="flex items-center gap-2 truncate">
              <Lock className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Authentication Security</span>
            </span>
            {authTestResponse && (
              <span className="px-1.5 py-0.5 rounded bg-[#090D18]/60 font-mono text-[10px]">
                {authTestResponse.results.length}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => setSubTab("authz-scanner")}
            className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs font-medium transition-colors text-left ${
              subTab === "authz-scanner"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <span className="flex items-center gap-2 truncate">
              <Users className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Authorization (BOLA/BFLA)</span>
            </span>
            {authzTestResponse && (
              <span className="px-1.5 py-0.5 rounded bg-[#090D18]/60 font-mono text-[10px]">
                {authzTestResponse.summary.confirmed > 0
                  ? `${authzTestResponse.summary.confirmed}!`
                  : authzTestResponse.results.length}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => setSubTab("input-scanner")}
            className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs font-medium transition-colors text-left ${
              subTab === "input-scanner"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <span className="flex items-center gap-2 truncate">
              <Terminal className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Injection &amp; Input Security</span>
            </span>
            {inputTestResponse && (
              <span className="px-1.5 py-0.5 rounded bg-[#090D18]/60 font-mono text-[10px]">
                {inputTestResponse.summary.confirmed > 0
                  ? `${inputTestResponse.summary.confirmed}!`
                  : inputTestResponse.summary.totalChecks}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => setSubTab("disclosure-scanner")}
            className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs font-medium transition-colors text-left ${
              subTab === "disclosure-scanner"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <span className="flex items-center gap-2 truncate">
              <Key className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Sensitive Data Exposure</span>
            </span>
            {disclosureTestResponse && (
              <span className="px-1.5 py-0.5 rounded bg-[#090D18]/60 font-mono text-[10px]">
                {disclosureTestResponse.summary.confirmedUnauthorized > 0
                  ? `${disclosureTestResponse.summary.confirmedUnauthorized}!`
                  : disclosureTestResponse.summary.totalChecks}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => setSubTab("misconfig-scanner")}
            className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs font-medium transition-colors text-left ${
              subTab === "misconfig-scanner"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <span className="flex items-center gap-2 truncate">
              <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Security Misconfiguration</span>
            </span>
            {misconfigTestResponse && (
              <span className="px-1.5 py-0.5 rounded bg-[#090D18]/60 font-mono text-[10px]">
                {misconfigTestResponse.findings.length}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => setSubTab("resource-scanner")}
            className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs font-medium transition-colors text-left ${
              subTab === "resource-scanner"
                ? "bg-[#6366F1] text-white"
                : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
            }`}
          >
            <span className="flex items-center gap-2 truncate">
              <Gauge className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Resource Consumption</span>
            </span>
            {resourceTestResponse && (
              <span className="px-1.5 py-0.5 rounded bg-[#090D18]/60 font-mono text-[10px]">
                {resourceTestResponse.findings.length}
              </span>
            )}
          </button>

          <div className="border-t border-[#263247] my-2 pt-2 space-y-1">
            <button
              type="button"
              onClick={() => setSubTab("domains")}
              className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs font-medium transition-colors text-left ${
                subTab === "domains"
                  ? "bg-[#6366F1] text-white"
                  : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
              }`}
            >
              <span className="flex items-center gap-2 truncate">
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                <span className="truncate">Security Taxonomy</span>
              </span>
              <span className="font-mono text-[10px]">{securityDomains.length}</span>
            </button>

            <button
              type="button"
              onClick={() => setSubTab("candidates")}
              className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs font-medium transition-colors text-left ${
                subTab === "candidates"
                  ? "bg-[#6366F1] text-white"
                  : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
              }`}
            >
              <span className="flex items-center gap-2 truncate">
                <Sparkles className="w-3.5 h-3.5 shrink-0" />
                <span className="truncate">Dynamic Candidates</span>
              </span>
              <span className="font-mono text-[10px]">{opportunities.length}</span>
            </button>
          </div>
        </aside>

        <div className="lg:col-span-9 min-w-0 space-y-6">

      {/* ── SUB-TAB: RESOURCE CONSUMPTION SCANNER (PHASE 3F) ── */}
      {subTab === "resource-scanner" && (
        <ResourceConsumptionScannerSubTab
          baseUrl={baseUrl}
          specSummary={specSummary}
          resourceTestResponse={resourceTestResponse}
          onRunResourceTests={onRunResourceTests}
          onCancelResourceTests={onCancelResourceTests}
          resourceTestingRunning={resourceTestingRunning}
          onNavigateToDiscovery={onNavigateToDiscovery}
        />
      )}

      {/* ── SUB-TAB: SECURITY MISCONFIGURATION SCANNER (PHASE 3E-B) ── */}
      {subTab === "misconfig-scanner" && (
        <MisconfigurationScannerSubTab
          baseUrl={baseUrl}
          specSummary={specSummary}
          misconfigTestResponse={misconfigTestResponse}
          onRunMisconfigTests={onRunMisconfigTests}
          misconfigTestingRunning={misconfigTestingRunning}
          onNavigateToDiscovery={onNavigateToDiscovery}
        />
      )}

      {/* ── SUB-TAB: SENSITIVE DATA & INFORMATION DISCLOSURE SCANNER (PHASE 3E-A) ── */}
      {subTab === "disclosure-scanner" && (
        <DisclosureScannerSubTab
          baseUrl={baseUrl}
          specSummary={specSummary}
          disclosureTestResponse={disclosureTestResponse}
          onRunDisclosureTests={onRunDisclosureTests}
          disclosureTestingRunning={disclosureTestingRunning}
          onNavigateToDiscovery={onNavigateToDiscovery}
        />
      )}

      {/* ── SUB-TAB 0: INJECTION & INPUT SECURITY SCANNER (PHASE 3D-A) ────────── */}
      {subTab === "input-scanner" && (
        <InputScannerSubTab
          baseUrl={baseUrl}
          specSummary={specSummary}
          inputTestResponse={inputTestResponse}
          onRunInputTests={onRunInputTests}
          inputTestingRunning={inputTestingRunning}
          onNavigateToDiscovery={onNavigateToDiscovery}
        />
      )}

      {/* ── SUB-TAB 1: AUTHORIZATION & BOLA / IDOR SCANNER (PHASE 3C-B) ─────── */}
      {subTab === "authz-scanner" && (
        <div className="space-y-6">
          {/* 1. DUAL-IDENTITY & ADMIN CONFIGURATION */}
          <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Users className="w-4 h-4 text-purple-400" />
                <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
                  1. Dual-Identity & Role Configuration
                </h3>
              </div>
              <span className="text-xs font-mono text-slate-400">Target: {baseUrl}</span>
            </div>

            <p className="text-xs text-slate-400 leading-relaxed">
              Real BOLA and privilege detection requires testing with at least two distinct user sessions (User A and User B).
              Spec to Code AI verifies whether Tenant A can access resources owned exclusively by Tenant B.
            </p>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Identity A (Tenant 1) */}
              <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-950/60 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-blue-400">Identity A (User / Tenant 1)</span>
                  <span className="text-[10px] font-mono text-slate-500">Owns Resource A</span>
                </div>
                <div>
                  <input
                    type="text"
                    value={userA_Name}
                    onChange={(e) => setUserA_Name(e.target.value)}
                    placeholder="Tenant A Name"
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 mb-2 font-mono"
                  />
                  <input
                    type="password"
                    value={userA_Token}
                    onChange={(e) => setUserA_Token(e.target.value)}
                    placeholder="User A Bearer Token / Credential"
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 font-mono"
                  />
                </div>
              </div>

              {/* Identity B (Tenant 2) */}
              <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-950/60 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-purple-400">Identity B (User / Tenant 2)</span>
                  <span className="text-[10px] font-mono text-slate-500">Owns Resource B</span>
                </div>
                <div>
                  <input
                    type="text"
                    value={userB_Name}
                    onChange={(e) => setUserB_Name(e.target.value)}
                    placeholder="Tenant B Name"
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 mb-2 font-mono"
                  />
                  <input
                    type="password"
                    value={userB_Token}
                    onChange={(e) => setUserB_Token(e.target.value)}
                    placeholder="User B Bearer Token / Credential"
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 font-mono"
                  />
                </div>
              </div>
            </div>

            {/* Optional Administrator Identity for BFLA */}
            <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-950/40 space-y-3">
              <label className="flex items-center gap-2 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={includeAdmin}
                  onChange={(e) => setIncludeAdmin(e.target.checked)}
                  className="rounded bg-slate-900 border-slate-700 text-blue-600 focus:ring-0"
                />
                <span className="text-xs font-semibold text-slate-200">
                  Include Administrator Account for Function-Level (BFLA) Testing
                </span>
              </label>

              {includeAdmin && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                  <input
                    type="text"
                    value={adminName}
                    onChange={(e) => setAdminName(e.target.value)}
                    placeholder="Administrator Name"
                    className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 font-mono"
                  />
                  <input
                    type="password"
                    value={adminToken}
                    onChange={(e) => setAdminToken(e.target.value)}
                    placeholder="Admin Bearer Token / Key"
                    className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 font-mono"
                  />
                </div>
              )}
            </div>
          </div>

          {/* 2. RESOURCE OWNERSHIP MAPPING (BOLA / IDOR) */}
          <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
                  2. Resource Ownership Mapping (BOLA / IDOR Targets)
                </h3>
                <p className="text-xs text-slate-400">
                  Map known resource identifiers to expected ownership policies. Never assumes ownership solely from IDs.
                </p>
              </div>

              <div className="flex items-center gap-2 text-xs">
                <button
                  type="button"
                  onClick={handleAutoPopulateBolaTargets}
                  className="px-2.5 py-1 rounded bg-slate-800 text-blue-300 hover:text-white flex items-center gap-1"
                >
                  <Sparkles className="w-3.5 h-3.5 text-blue-400" />
                  Auto-Detect Targets
                </button>
                <button
                  type="button"
                  onClick={handleAddCustomBolaTarget}
                  className="px-2.5 py-1 rounded bg-slate-800 text-slate-200 hover:text-white flex items-center gap-1"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Add Target
                </button>
              </div>
            </div>

            <div className="space-y-2">
              {bolaTargets.map((target, idx) => (
                <div
                  key={target.id}
                  className="p-3 rounded-lg border border-slate-800 bg-slate-950 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <MethodBadge method={target.method} />
                    <span className="font-mono text-slate-200 font-semibold">{target.pathPattern}</span>
                  </div>

                  <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
                    <div>
                      <span className="text-slate-500 mr-1">User A ID:</span>
                      <input
                        type="text"
                        value={target.userA_ResourceId}
                        onChange={(e) => {
                          const val = e.target.value;
                          setBolaTargets((prev) =>
                            prev.map((t, i) => (i === idx ? { ...t, userA_ResourceId: val } : t))
                          );
                        }}
                        className="w-16 px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-blue-300 font-bold"
                      />
                    </div>

                    <div>
                      <span className="text-slate-500 mr-1">User B ID:</span>
                      <input
                        type="text"
                        value={target.userB_ResourceId}
                        onChange={(e) => {
                          const val = e.target.value;
                          setBolaTargets((prev) =>
                            prev.map((t, i) => (i === idx ? { ...t, userB_ResourceId: val } : t))
                          );
                        }}
                        className="w-16 px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-purple-300 font-bold"
                      />
                    </div>

                    <div>
                      <span className="text-slate-500 mr-1">Policy:</span>
                      <select
                        value={target.expectedPolicy}
                        onChange={(e) => {
                          const val = e.target.value as any;
                          setBolaTargets((prev) =>
                            prev.map((t, i) => (i === idx ? { ...t, expectedPolicy: val } : t))
                          );
                        }}
                        className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-200 text-[11px]"
                      >
                        <option value="OWNER_ONLY">OWNER_ONLY (Private)</option>
                        <option value="PUBLIC_READ">PUBLIC_READ (Public)</option>
                        <option value="ROLE_RESTRICTED">ROLE_RESTRICTED</option>
                      </select>
                    </div>

                    {bolaTargets.length > 1 && (
                      <button
                        type="button"
                        onClick={() => handleRemoveBolaTarget(target.id)}
                        className="p-1 text-slate-500 hover:text-rose-400"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* 3. FUNCTION-LEVEL & PROPERTY-LEVEL CONTROLS */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* BFLA Target Card */}
            <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-3">
              <div className="flex items-center justify-between">
                <label className="flex items-center gap-2 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={runBfla}
                    onChange={(e) => setRunBfla(e.target.checked)}
                    className="rounded bg-slate-900 border-slate-700 text-blue-600 focus:ring-0"
                  />
                  <span className="text-xs font-bold text-slate-200">
                    Function-Level Checks (BFLA)
                  </span>
                </label>
                <span className="text-[10px] text-purple-400 font-mono">API5:2023</span>
              </div>

              {runBfla && (
                <div className="space-y-2 text-xs">
                  {bflaTargets.map((t, idx) => (
                    <div key={t.id} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-slate-200">{t.path}</span>
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-purple-950 text-purple-300 border border-purple-800">
                          Role: {t.requiredRole}
                        </span>
                      </div>
                      <p className="text-slate-400 text-[11px]">{t.description}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* BOPLA Target Card */}
            <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-3">
              <div className="flex items-center justify-between">
                <label className="flex items-center gap-2 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={runBopla}
                    onChange={(e) => setRunBopla(e.target.checked)}
                    className="rounded bg-slate-900 border-slate-700 text-blue-600 focus:ring-0"
                  />
                  <span className="text-xs font-bold text-slate-200">
                    Property-Level / Mass Assignment (BOPLA)
                  </span>
                </label>
                <span className="text-[10px] text-blue-400 font-mono">API3:2023</span>
              </div>

              {runBopla && (
                <div className="space-y-2 text-xs">
                  {boplaTargets.map((t, idx) => (
                    <div key={t.id} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-slate-200">
                          {t.method} {t.path}
                        </span>
                        <span className="text-[10px] text-slate-400 font-mono">
                          [{t.protectedProperties.join(", ")}]
                        </span>
                      </div>
                      <label className="flex items-center gap-1.5 cursor-pointer text-[11px] text-amber-300 bg-amber-950/30 p-1.5 rounded border border-amber-900/40">
                        <input
                          type="checkbox"
                          checked={t.confirmedMutationApproved}
                          onChange={(e) => {
                            const checked = e.target.checked;
                            setBoplaTargets((prev) =>
                              prev.map((item, i) =>
                                i === idx ? { ...item, confirmedMutationApproved: checked } : item
                              )
                            );
                          }}
                          className="rounded bg-slate-900 border-slate-700 text-amber-500 focus:ring-0"
                        />
                        <span>Approve Property Mutation Testing (Modifies Backend State)</span>
                      </label>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* 4. EXECUTE BUTTON */}
          <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex items-center justify-between gap-4">
            <div className="text-xs text-slate-400">
              Differential testing dispatches baseline requests with authorized credentials and probes for cross-tenant data leakage.
            </div>

            <button
              onClick={handleExecuteAuthzScan}
              disabled={authzTestingRunning}
              className={`px-5 py-2.5 rounded-xl text-xs font-bold tracking-wide uppercase flex items-center gap-2 shrink-0 transition-all ${
                authzTestingRunning
                  ? "bg-slate-800 text-slate-500 cursor-not-allowed"
                  : "bg-purple-600 hover:bg-purple-500 text-white shadow-lg shadow-purple-600/30"
              }`}
            >
              {authzTestingRunning ? (
                <>
                  <Clock className="w-4 h-4 animate-spin text-purple-200" />
                  Testing Authorization...
                </>
              ) : (
                <>
                  <Play className="w-4 h-4 fill-white" />
                  Execute Authorization & BOLA Checks
                </>
              )}
            </button>
          </div>

          {/* 5. RESULTS DISPLAY */}
          {authzTestResponse && (
            <div className="space-y-4 pt-2">
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-900/60">
                  <div className="text-[11px] font-medium text-slate-400">Total Checks</div>
                  <div className="text-xl font-bold font-mono text-slate-200 mt-1">
                    {authzTestResponse.summary.total}
                  </div>
                  <div className="text-[10px] text-slate-500 mt-0.5">{authzTestResponse.summary.durationMs}ms total</div>
                </div>

                <div
                  className={`p-3.5 rounded-xl border ${
                    authzTestResponse.summary.confirmed > 0
                      ? "border-rose-600 bg-rose-950/30 animate-pulse"
                      : "border-slate-800 bg-slate-900/60"
                  }`}
                >
                  <div className="text-[11px] font-semibold text-rose-400">Confirmed BOLA/Vulns</div>
                  <div className="text-xl font-bold font-mono text-rose-400 mt-1">
                    {authzTestResponse.summary.confirmed}
                  </div>
                  <div className="text-[10px] text-rose-500 mt-0.5">Empirical data leakage</div>
                </div>

                <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-900/60">
                  <div className="text-[11px] font-medium text-slate-400">Potential Weaknesses</div>
                  <div className="text-xl font-bold font-mono text-amber-400 mt-1">
                    {authzTestResponse.summary.potential}
                  </div>
                  <div className="text-[10px] text-slate-500 mt-0.5">Unchecked 200 responses</div>
                </div>

                <div className="p-3.5 rounded-xl border border-emerald-950 bg-emerald-950/20">
                  <div className="text-[11px] font-semibold text-emerald-400">Not Confirmed (Secure)</div>
                  <div className="text-xl font-bold font-mono text-emerald-400 mt-1">
                    {authzTestResponse.summary.notConfirmed}
                  </div>
                  <div className="text-[10px] text-emerald-500 mt-0.5">403/404 enforced</div>
                </div>

                <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-900/60">
                  <div className="text-[11px] font-medium text-slate-400">Inconclusive</div>
                  <div className="text-xl font-bold font-mono text-slate-400 mt-1">
                    {authzTestResponse.summary.inconclusive}
                  </div>
                  <div className="text-[10px] text-slate-500 mt-0.5">Failed baselines / skipped</div>
                </div>
              </div>

              {/* Individual Result Cards */}
              <div className="space-y-2">
                {authzTestResponse.results.map((res) => {
                  const isExpanded = expandedAuthzResult === res.id;
                  const isConfirmed = res.verdict === "CONFIRMED";

                  return (
                    <div
                      key={res.id}
                      className={`rounded-xl border transition-all ${
                        isConfirmed
                          ? "border-rose-700/80 bg-rose-950/20 shadow-lg shadow-rose-950/40"
                          : res.verdict === "POTENTIAL"
                          ? "border-amber-700/60 bg-amber-950/20"
                          : "border-slate-800 bg-slate-900/60"
                      }`}
                    >
                      <div
                        onClick={() => setExpandedAuthzResult(isExpanded ? null : res.id)}
                        className="p-3.5 flex items-center justify-between gap-3 cursor-pointer select-none"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <AuthzVerdictBadge verdict={res.verdict} />
                          <SeverityBadge severity={res.severity} />
                          <MethodBadge method={res.method} />
                          <span className="font-mono text-xs text-slate-200 font-semibold truncate">
                            {res.targetPath}
                          </span>
                          <span className="text-xs text-purple-400 font-mono hidden sm:inline-block">
                            [{res.vulnerabilityType}]
                          </span>
                        </div>

                        <div className="flex items-center gap-3 shrink-0 text-xs font-mono">
                          <span className="text-slate-400 hidden md:inline-block">
                            {res.owaspCategory.split("-")[0]}
                          </span>
                          {isExpanded ? (
                            <ChevronUp className="w-4 h-4 text-slate-400" />
                          ) : (
                            <ChevronDown className="w-4 h-4 text-slate-400" />
                          )}
                        </div>
                      </div>

                      {isExpanded && (
                        <div className="px-4 pb-4 pt-2 border-t border-slate-800/80 bg-slate-950/60 text-xs space-y-3">
                          {/* Comparative Traces */}
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-2 font-mono text-[11px]">
                            {res.baselineTraceA && (
                              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                                <span className="text-slate-500 block">Baseline A ({res.baselineTraceA.identityName}):</span>
                                <span className="font-bold text-emerald-400">
                                  HTTP {res.baselineTraceA.httpStatus ?? "None"} ({res.baselineTraceA.durationMs}ms)
                                </span>
                              </div>
                            )}

                            {res.baselineTraceB && (
                              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                                <span className="text-slate-500 block">Baseline B ({res.baselineTraceB.identityName}):</span>
                                <span className="font-bold text-emerald-400">
                                  HTTP {res.baselineTraceB.httpStatus ?? "None"} ({res.baselineTraceB.durationMs}ms)
                                </span>
                              </div>
                            )}

                            <div
                              className={`p-2.5 rounded-lg border ${
                                isConfirmed
                                  ? "bg-rose-950/40 border-rose-800"
                                  : "bg-slate-900 border-slate-800"
                              }`}
                            >
                              <span className="text-slate-500 block">Cross-Access Probe:</span>
                              <span
                                className={`font-bold ${
                                  isConfirmed ? "text-rose-400" : "text-emerald-400"
                                }`}
                              >
                                HTTP {res.probeTrace.httpStatus ?? "None"} ({res.probeTrace.durationMs}ms)
                              </span>
                            </div>
                          </div>

                          {/* Exposed Data Callout */}
                          {res.exposedDataDetected && res.exposedDataDetected.length > 0 && (
                            <div className="p-2.5 rounded-lg bg-rose-950/30 border border-rose-800/80 text-rose-300">
                              <span className="font-bold block mb-1">
                                ⚠️ Confirmed Data Exposure Detected:
                              </span>
                              <ul className="list-disc list-inside space-y-0.5 text-[11px]">
                                {res.exposedDataDetected.map((item, idx) => (
                                  <li key={idx} className="font-mono">
                                    {item}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}

                          {/* Description & Evidence */}
                          <div>
                            <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400 mb-1">
                              Evidence Analysis
                            </div>
                            <p className="text-slate-300 leading-relaxed">{res.description}</p>
                            <p className="text-slate-400 text-[11px] mt-1 font-mono">{res.evidence}</p>
                          </div>

                          {/* Remediation */}
                          {res.remediation && (
                            <div className="p-3 rounded-lg border border-slate-800 bg-slate-900/80">
                              <div className="text-[11px] font-bold uppercase tracking-wider text-blue-400 mb-1">
                                Remediation Guidance
                              </div>
                              <p className="text-slate-300 leading-relaxed text-[11px]">{res.remediation}</p>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ── SUB-TAB 2: AUTHENTICATION SCANNER (PHASE 3C-A) ──────────────────── */}
      {subTab === "auth-scanner" && (
        <div className="space-y-6">
          {/* Identity & Credentials */}
          <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Key className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
                  Authentication Baseline Credentials
                </h3>
              </div>
              <span className="text-[11px] text-slate-400 font-mono">Target: {baseUrl}</span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Identity Name
                </label>
                <input
                  type="text"
                  value={identityName}
                  onChange={(e) => setIdentityName(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 font-mono"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Scheme
                </label>
                <select
                  value={authScheme}
                  onChange={(e) => setAuthScheme(e.target.value as AuthScheme)}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 font-mono"
                >
                  <option value="bearer">Bearer Token</option>
                  <option value="apiKey">API Key</option>
                  <option value="basic">Basic Auth</option>
                  <option value="cookie">Cookie Session</option>
                </select>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              {authScheme === "bearer" && (
                <input
                  type={showSecret ? "text" : "password"}
                  value={bearerToken}
                  onChange={(e) => setBearerToken(e.target.value)}
                  placeholder="Bearer Token"
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 font-mono"
                />
              )}
              {authScheme === "apiKey" && (
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={apiKeyParamName}
                    onChange={(e) => setApiKeyParamName(e.target.value)}
                    placeholder="Parameter Name"
                    className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 font-mono"
                  />
                  <input
                    type={showSecret ? "text" : "password"}
                    value={apiKeyValue}
                    onChange={(e) => setApiKeyValue(e.target.value)}
                    placeholder="Key Value"
                    className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 font-mono"
                  />
                </div>
              )}
            </div>

            <div className="flex items-center justify-between pt-2">
              <div className="flex items-center gap-4 text-xs text-slate-300">
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={testMissingCreds}
                    onChange={(e) => setTestMissingCreds(e.target.checked)}
                    className="rounded bg-slate-900 border-slate-700 text-blue-600 focus:ring-0"
                  />
                  <span>Missing Credentials Check</span>
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={testInvalidCreds}
                    onChange={(e) => setTestInvalidCreds(e.target.checked)}
                    className="rounded bg-slate-900 border-slate-700 text-blue-600 focus:ring-0"
                  />
                  <span>Invalid Credentials Check</span>
                </label>
              </div>

              <button
                onClick={handleExecuteAuthScan}
                disabled={authTestingRunning}
                className="px-4 py-2 rounded-xl text-xs font-bold uppercase bg-emerald-600 hover:bg-emerald-500 text-white flex items-center gap-2"
              >
                {authTestingRunning ? <Clock className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5 fill-white" />}
                Execute Auth Checks
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── SUB-TAB 3: SECURITY SCANNER DOMAIN TAXONOMY ────────────────────── */}
      {subTab === "domains" && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-blue-400" />
              Security Assessment Domains ({securityDomains.length})
            </h3>
            <span className="text-xs text-slate-500">Domain-based assessment taxonomy</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {securityDomains.map((domain) => {
              const isSelected = selectedDomainId === domain.id;
              const isAvailable = domain.status === "AVAILABLE";

              return (
                <div
                  key={domain.id}
                  onClick={() => {
                    if (domain.id === "sec-auth") setSubTab("auth-scanner");
                    else if (domain.id === "sec-authz" || domain.id === "sec-data") setSubTab("authz-scanner");
                    else setSelectedDomainId(isSelected ? "all" : domain.id);
                  }}
                  className={`p-4 rounded-xl border cursor-pointer transition-all ${
                    isAvailable
                      ? "bg-slate-900/90 border-emerald-500/60 shadow-lg shadow-emerald-950/30 ring-1 ring-emerald-500/30"
                      : isSelected
                      ? "bg-slate-900 border-blue-500/60 ring-1 ring-blue-500/40"
                      : "bg-slate-900/60 border-slate-800 hover:border-slate-700 hover:bg-slate-900/90"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2 mb-2">
                    <div className="flex items-center gap-2">
                      <div className="p-1.5 rounded-lg bg-slate-800/80 border border-slate-700/60">
                        {getDomainIcon(domain.id)}
                      </div>
                      <div>
                        <h4 className="text-xs font-semibold text-slate-200">{domain.shortName}</h4>
                        <span className="text-[10px] text-slate-400 font-mono">{domain.phase}</span>
                      </div>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase border ${
                        isAvailable
                          ? "bg-emerald-950/80 text-emerald-300 border-emerald-800"
                          : "bg-amber-950/80 text-amber-400 border-amber-800/60"
                      }`}
                    >
                      {domain.status}
                    </span>
                  </div>

                  <p className="text-[11px] text-slate-400 line-clamp-2 mb-2 leading-relaxed">
                    {domain.description}
                  </p>

                  {domain.owaspReference && (
                    <div className="text-[10px] text-purple-400/90 font-mono truncate">
                      {domain.owaspReference}
                    </div>
                  )}

                  {isAvailable && (
                    <div className="mt-2 pt-2 border-t border-slate-800 text-[10px] text-emerald-400 flex items-center gap-1 font-semibold">
                      <span>Click to open live scanner →</span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ── SUB-TAB 4: DYNAMIC CANDIDATES FROM SPECIFICATION ───────────────── */}
      {subTab === "candidates" && (
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-purple-400" />
                Dynamic Security Candidates ({opportunities.length})
              </h3>
              <p className="text-xs text-slate-400">
                Potential security testing opportunities surfaced by specification analysis
              </p>
            </div>
          </div>

          <div className="space-y-2">
            {opportunities.map((opp, idx) => (
              <div
                key={idx}
                className="p-3.5 rounded-xl border border-slate-800 bg-slate-900/60 text-xs space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <OriginBadge origin="SECURITY_CANDIDATE" />
                    <MethodBadge method={opp.method} />
                    <span className="font-mono text-slate-200 font-semibold">{opp.path}</span>
                    <span className="text-slate-400">• {opp.title}</span>
                  </div>
                  <span className="text-[10px] font-mono text-purple-400 bg-purple-950/60 border border-purple-800/40 px-2 py-0.5 rounded">
                    {opp.owaspCategory}
                  </span>
                </div>
                <p className="text-slate-400 text-[11px]">{opp.relevance}</p>
              </div>
            ))}
          </div>
        </div>
      )}
        </div>
      </div>
    </div>
  );
}

function getDomainIcon(id: string) {
  switch (id) {
    case "sec-auth":
      return <Lock className="w-4 h-4 text-emerald-400" />;
    case "sec-authz":
      return <Users className="w-4 h-4 text-purple-400" />;
    case "sec-input":
      return <Terminal className="w-4 h-4 text-rose-400" />;
    case "sec-data":
      return <Database className="w-4 h-4 text-blue-400" />;
    case "sec-config":
      return <FileCode className="w-4 h-4 text-cyan-400" />;
    case "sec-rate":
      return <Gauge className="w-4 h-4 text-emerald-400" />;
    case "sec-reliability":
      return <Activity className="w-4 h-4 text-indigo-400" />;
    default:
      return <ShieldAlert className="w-4 h-4 text-slate-400" />;
  }
}
