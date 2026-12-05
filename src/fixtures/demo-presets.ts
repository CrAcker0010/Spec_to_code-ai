/**
 * API Forge — Isolated Demonstration Fixtures & Presets
 *
 * ISOLATION GUARANTEE:
 * These fixtures are strictly for optional UI demonstration modes.
 * Production scanning engines (Phase 3A, 3B, 3C-A, 3C-B, 3D-A) must NEVER
 * depend on or import these presets for live scanning logic.
 */

import type { TestCase } from "@/lib/tester/types";

// Re-export specifications from existing presets with explicit DEMO labels
export {
  FIXTURE_A_LIBRARY_SPEC,
  FIXTURE_B_USER_MANAGEMENT_SPEC,
  FIXTURE_C_ECOMMERCE_SPEC,
  BROKEN_CONTRACT_SPEC,
} from "@/lib/discovery/presets";

export {
  LIBRARY_API_PRESET,
  TRUTHFUL_FAILURE_PRESET,
} from "@/lib/tester/presets";

export interface DemoPresetCatalogItem {
  id: string;
  name: string;
  category: "OpenAPI Spec" | "Functional Suite";
  description: string;
  origin: "DEMO_PRESET";
  apiTitle: string;
  version: string;
}

export const DEMO_PRESET_CATALOG: DemoPresetCatalogItem[] = [
  {
    id: "demo-spec-library",
    name: "Library Management API (OpenAPI 3.1)",
    category: "OpenAPI Spec",
    description: "CRUD operations on books collection with numeric IDs, schema validation, and /health",
    origin: "DEMO_PRESET",
    apiTitle: "Library Management API",
    version: "1.0.0",
  },
  {
    id: "demo-spec-users",
    name: "User Management API (OpenAPI 3.0 YAML)",
    category: "OpenAPI Spec",
    description: "Role-restricted user accounts, Bearer auth, admin metrics, and profile endpoints",
    origin: "DEMO_PRESET",
    apiTitle: "User Management Service",
    version: "2.1.0",
  },
  {
    id: "demo-spec-ecommerce",
    name: "E-Commerce API (OpenAPI 3.1)",
    category: "OpenAPI Spec",
    description: "Products, orders, UUID identifiers, nested arrays, and monetary constraints",
    origin: "DEMO_PRESET",
    apiTitle: "E-Commerce Platform API",
    version: "1.5.0",
  },
  {
    id: "demo-spec-broken",
    name: "Negative Contract Violation API",
    category: "OpenAPI Spec",
    description: "Deliberately flawed spec to demonstrate strict schema mismatch and header mismatch detection",
    origin: "DEMO_PRESET",
    apiTitle: "Broken Contract API",
    version: "0.9.0",
  },
  {
    id: "demo-functional-library",
    name: "Library 10-Step Sequential CRUD Suite",
    category: "Functional Suite",
    description: "Health check, create book, variable extraction ({{id}}), get by ID, update, delete",
    origin: "DEMO_PRESET",
    apiTitle: "Library Management API",
    version: "1.0.0",
  },
  {
    id: "demo-functional-failures",
    name: "Truthful Failure & SSRF Error Suite",
    category: "Functional Suite",
    description: "Demonstrates truthful reporting on 404, status code mismatches, and SSRF blocking",
    origin: "DEMO_PRESET",
    apiTitle: "Security & Diagnostic Probes",
    version: "1.0.0",
  },
];
