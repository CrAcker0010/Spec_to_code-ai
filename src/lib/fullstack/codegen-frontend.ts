/**
 * API Forge — Generic Frontend Code Generator
 *
 * Generates a complete React + TypeScript + Vite + Tailwind CSS application
 * tailored to a validated FullStackDefinition:
 * - Types & API Client (Typed operations, arbitrary path params, configurable URL)
 * - Navigation, Layout, Dashboard, and Entity CRUD Pages
 * - Interactive forms, data tables, search, filters, delete confirmation dialogs
 * - No fake data, no nonfunctional buttons, no hardcoded id assumptions
 */

import type {
  FullStackDefinition,
  FullStackEntity,
  FullStackField,
  FrontendPage,
} from "./types";
import type { GeneratedFile } from "@/lib/codegen/express";

// ── Helpers ───────────────────────────────────────────────────────────────────

function cap(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function toPascal(s: string): string {
  return s
    .replace(/[_-]/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .replace(/\s+/g, "");
}

function fieldTsType(field: FullStackField): string {
  switch (field.type) {
    case "integer":
    case "number":
      return "number";
    case "boolean":
      return "boolean";
    case "enum":
      if (field.enumValues && field.enumValues.length > 0) {
        return field.enumValues.map((v) => JSON.stringify(v)).join(" | ");
      }
      return "string";
    default:
      return "string";
  }
}

// ── 1. Types File Generator ───────────────────────────────────────────────────

function generateTypesTs(def: FullStackDefinition): string {
  const interfaces: string[] = [
    `/**`,
    ` * Generated TypeScript Interfaces for ${def.name}`,
    ` * Derived from FullStackDefinition`,
    ` */`,
    ``,
  ];

  for (const entity of def.entities) {
    const typeName = toPascal(entity.singularName);

    // Full Entity interface
    interfaces.push(`export interface ${typeName} {`);
    for (const field of entity.fields) {
      const opt = field.required ? "" : "?";
      interfaces.push(`  ${field.name}${opt}: ${fieldTsType(field)};`);
    }
    interfaces.push(`}`);
    interfaces.push(``);

    // Create Input interface (exclude auto-generated identity field)
    interfaces.push(`export interface Create${typeName}Input {`);
    for (const field of entity.fields) {
      if (field.isIdentity) continue;
      const opt = field.required ? "" : "?";
      interfaces.push(`  ${field.name}${opt}: ${fieldTsType(field)};`);
    }
    interfaces.push(`}`);
    interfaces.push(``);

    // Update Input interface
    interfaces.push(`export interface Update${typeName}Input {`);
    for (const field of entity.fields) {
      if (field.isIdentity) continue;
      interfaces.push(`  ${field.name}?: ${fieldTsType(field)};`);
    }
    interfaces.push(`}`);
    interfaces.push(``);
  }

  return interfaces.join("\n");
}

// ── 2. Typed API Client Generator ─────────────────────────────────────────────

function generateApiClient(def: FullStackDefinition): string {
  const lines: string[] = [
    `/**`,
    ` * Typed API Client for ${def.name}`,
    ` * Automatically handles requests, path parameters, and JSON payloads`,
    ` */`,
    ``,
    `import type {`,
  ];

  for (const entity of def.entities) {
    const typeName = toPascal(entity.singularName);
    lines.push(`  ${typeName},`, `  Create${typeName}Input,`, `  Update${typeName}Input,`);
  }
  lines.push(`} from "./types";`, ``);

  lines.push(
    `export class ApiClientError extends Error {`,
    `  constructor(public statusCode: number, public message: string, public details?: unknown) {`,
    `    super(message);`,
    `    this.name = "ApiClientError";`,
    `  }`,
    `}`,
    ``,
    `const API_BASE = (import.meta.env.VITE_API_URL || "http://localhost:3001").replace(/\\/+$/, "");`,
    ``,
    `async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {`,
    `  const url = \`\${API_BASE}\${endpoint}\`;`,
    `  const headers = {`,
    `    "Content-Type": "application/json",`,
    `    ...(options.headers || {}),`,
    `  };`,
    ``,
    `  const res = await fetch(url, { ...options, headers });`,
    ``,
    `  if (res.status === 204) {`,
    `    return undefined as unknown as T;`,
    `  }`,
    ``,
    `  let data: any;`,
    `  try {`,
    `    data = await res.json();`,
    `  } catch {`,
    `    data = null;`,
    `  }`,
    ``,
    `  if (!res.ok) {`,
    `    const errMsg = data?.error || data?.message || \`HTTP \${res.status} \${res.statusText}\`;`,
    `    throw new ApiClientError(res.status, errMsg, data);`,
    `  }`,
    ``,
    `  return data as T;`,
    `}`,
    ``
  );

  for (const entity of def.entities) {
    const typeName = toPascal(entity.singularName);
    const pluralPascal = toPascal(entity.name);
    const idField = entity.identityField;

    lines.push(`// ── ${entity.displayName} Operations ──`);

    if (entity.operations.includes("list")) {
      lines.push(
        `export async function list${pluralPascal}(params?: { search?: string; limit?: number; offset?: number }): Promise<${typeName}[]> {`,
        `  const query = new URLSearchParams();`,
        `  if (params?.search) query.set("search", params.search);`,
        `  if (params?.limit) query.set("limit", String(params.limit));`,
        `  if (params?.offset) query.set("offset", String(params.offset));`,
        `  const qs = query.toString() ? \`?\${query.toString()}\` : "";`,
        `  return request<${typeName}[]>(\`/${entity.name}\${qs}\`);`,
        `}`,
        ``
      );
    }

    if (entity.operations.includes("read")) {
      lines.push(
        `export async function get${typeName}(${idField}: string | number): Promise<${typeName}> {`,
        `  return request<${typeName}>(\`/${entity.name}/\${encodeURIComponent(${idField})}\`);`,
        `}`,
        ``
      );
    }

    if (entity.operations.includes("create")) {
      lines.push(
        `export async function create${typeName}(data: Create${typeName}Input): Promise<${typeName}> {`,
        `  return request<${typeName}>(\`/${entity.name}\`, {`,
        `    method: "POST",`,
        `    body: JSON.stringify(data),`,
        `  });`,
        `}`,
        ``
      );
    }

    if (entity.operations.includes("update")) {
      lines.push(
        `export async function update${typeName}(${idField}: string | number, data: Update${typeName}Input): Promise<${typeName}> {`,
        `  return request<${typeName}>(\`/${entity.name}/\${encodeURIComponent(${idField})}\`, {`,
        `    method: "PUT",`,
        `    body: JSON.stringify(data),`,
        `  });`,
        `}`,
        ``
      );
    }

    if (entity.operations.includes("delete")) {
      lines.push(
        `export async function delete${typeName}(${idField}: string | number): Promise<void> {`,
        `  return request<void>(\`/${entity.name}/\${encodeURIComponent(${idField})}\`, {`,
        `    method: "DELETE",`,
        `  });`,
        `}`,
        ``
      );
    }
  }

  return lines.join("\n");
}

// ── 3. UI Component Generators ────────────────────────────────────────────────

function generateNotificationComponent(): string {
  return `import React from "react";
import { CheckCircle2, AlertCircle, X } from "lucide-react";

export interface ToastMessage {
  id: string;
  type: "success" | "error" | "info";
  message: string;
}

interface NotificationProps {
  notifications: ToastMessage[];
  onDismiss: (id: string) => void;
}

export const NotificationContainer: React.FC<NotificationProps> = ({ notifications, onDismiss }) => {
  if (notifications.length === 0) return null;

  return (
    <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none">
      {notifications.map((n) => (
        <div
          key={n.id}
          className={\`pointer-events-auto flex items-start gap-3 p-4 rounded-xl shadow-xl border text-sm transition-all duration-200 \${
            n.type === "success"
              ? "bg-emerald-950/90 text-emerald-200 border-emerald-800"
              : n.type === "error"
              ? "bg-rose-950/90 text-rose-200 border-rose-800"
              : "bg-slate-900/90 text-slate-200 border-slate-700"
          }\`}
        >
          {n.type === "success" ? (
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <AlertCircle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          )}
          <div className="flex-1 font-medium">{n.message}</div>
          <button
            type="button"
            onClick={() => onDismiss(n.id)}
            className="text-slate-400 hover:text-white transition"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      ))}
    </div>
  );
};
`;
}

function generateLoadingAndEmptyComponents(): string {
  return `import React from "react";
import { Loader2, Inbox, AlertTriangle } from "lucide-react";

export const LoadingSpinner: React.FC<{ message?: string }> = ({ message = "Loading data..." }) => (
  <div className="flex flex-col items-center justify-center p-12 text-slate-400">
    <Loader2 className="w-8 h-8 text-blue-500 animate-spin mb-3" />
    <span className="text-sm font-medium">{message}</span>
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}> = ({ title, description, actionLabel, onAction }) => (
  <div className="flex flex-col items-center justify-center p-12 border-2 border-dashed border-slate-800 rounded-2xl text-center my-6">
    <div className="p-4 bg-slate-900 rounded-full text-slate-400 mb-4">
      <Inbox className="w-8 h-8" />
    </div>
    <h3 className="text-lg font-semibold text-slate-200 mb-1">{title}</h3>
    <p className="text-sm text-slate-400 max-w-sm mb-6">{description}</p>
    {actionLabel && onAction && (
      <button
        type="button"
        onClick={onAction}
        data-testid="empty-action-button"
        className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-xl text-sm font-medium transition shadow-lg shadow-blue-600/20"
      >
        {actionLabel}
      </button>
    )}
  </div>
);

export const ErrorAlert: React.FC<{ message: string; onRetry?: () => void }> = ({ message, onRetry }) => (
  <div className="p-4 bg-rose-950/40 border border-rose-800/80 rounded-xl text-rose-300 flex items-center justify-between gap-3 my-4">
    <div className="flex items-center gap-2">
      <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0" />
      <span className="text-sm font-medium">{message}</span>
    </div>
    {onRetry && (
      <button
        type="button"
        onClick={onRetry}
        className="px-3 py-1 bg-rose-900/60 hover:bg-rose-800 text-xs font-semibold rounded-lg text-rose-100 transition"
      >
        Retry
      </button>
    )}
  </div>
);
`;
}

function generateConfirmDialog(): string {
  return `import React from "react";
import { AlertCircle } from "lucide-react";

interface ConfirmDialogProps {
  isOpen: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  onConfirm: () => void;
  onCancel: () => void;
  loading?: boolean;
}

export const ConfirmDialog: React.FC<ConfirmDialogProps> = ({
  isOpen,
  title,
  message,
  confirmLabel = "Delete",
  onConfirm,
  onCancel,
  loading = false,
}) => {
  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm animate-fade-in">
      <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full p-6 shadow-2xl text-slate-100">
        <div className="flex items-center gap-3 text-rose-400 mb-4">
          <div className="p-2.5 bg-rose-950/60 border border-rose-800/60 rounded-xl">
            <AlertCircle className="w-6 h-6" />
          </div>
          <h3 className="text-lg font-bold">{title}</h3>
        </div>
        <p className="text-sm text-slate-300 leading-relaxed mb-6">{message}</p>
        <div className="flex justify-end gap-3">
          <button
            type="button"
            onClick={onCancel}
            disabled={loading}
            data-testid="cancel-delete-button"
            className="px-4 py-2 rounded-xl text-sm font-medium text-slate-300 hover:bg-slate-800 transition"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={loading}
            data-testid="confirm-delete-button"
            className="px-4 py-2 rounded-xl text-sm font-medium bg-rose-600 hover:bg-rose-500 text-white transition shadow-lg shadow-rose-600/30 disabled:opacity-50"
          >
            {loading ? "Deleting..." : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
};
`;
}

// ── 4. Dashboard Page Generator ───────────────────────────────────────────────

function generateDashboardPage(def: FullStackDefinition): string {
  const cards = def.entities
    .map((e) => {
      const typeName = toPascal(e.singularName);
      const pluralPascal = toPascal(e.name);
      return `        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-lg">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-400">${e.displayName}</h3>
            <span className="w-2.5 h-2.5 rounded-full bg-blue-500 animate-pulse" />
          </div>
          <div className="text-3xl font-extrabold text-white mb-2">
            {loading ? "..." : counts["${e.name}"] ?? 0}
          </div>
          <p className="text-xs text-slate-400 mb-4">${e.description || `Manage records in ${e.name}`}</p>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => onNavigate("/${e.name}")}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-lg transition"
            >
              View Records
            </button>
            ${
              e.operations.includes("create")
                ? `<button
              type="button"
              onClick={() => onNavigate("/${e.name}/create")}
              className="px-3 py-1.5 bg-blue-600/20 hover:bg-blue-600/30 text-blue-300 text-xs font-medium rounded-lg transition border border-blue-500/30"
            >
              + Create
            </button>`
                : ""
            }
          </div>
        </div>`;
    })
    .join("\n");

  const fetchCalls = def.entities
    .filter((e) => e.operations.includes("list"))
    .map((e) => {
      const pluralPascal = toPascal(e.name);
      return `      api.list${pluralPascal}().then((res) => {
        newCounts["${e.name}"] = res.length;
      }).catch(() => {
        newCounts["${e.name}"] = 0;
      })`;
    })
    .join(",\n");

  return `import React, { useState, useEffect } from "react";
import * as api from "../api/client";
import { Sparkles, ArrowRight } from "lucide-react";

interface DashboardProps {
  onNavigate: (route: string) => void;
}

export const Dashboard: React.FC<DashboardProps> = ({ onNavigate }) => {
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchCounts = async () => {
      setLoading(true);
      const newCounts: Record<string, number> = {};
      try {
        await Promise.all([
${fetchCalls}
        ]);
        setCounts(newCounts);
      } finally {
        setLoading(false);
      }
    };
    fetchCounts();
  }, []);

  return (
    <div className="space-y-8">
      {/* Header Banner */}
      <div className="p-8 bg-gradient-to-r from-blue-950/60 to-slate-900 border border-blue-900/40 rounded-3xl relative overflow-hidden">
        <div className="relative z-10">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-blue-500/10 text-blue-300 text-xs font-mono font-medium border border-blue-500/20 mb-4">
            <Sparkles className="w-3.5 h-3.5" />
            Active Full-Stack Architecture
          </div>
          <h1 className="text-3xl font-extrabold text-white tracking-tight mb-2">
            ${def.name}
          </h1>
          <p className="text-slate-300 max-w-2xl text-sm leading-relaxed">
            ${def.description || "Generated application with persistent SQLite storage and typed REST endpoints."}
          </p>
        </div>
      </div>

      {/* Metric Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
${cards}
      </div>
    </div>
  );
};
`;
}

// ── 5. Entity List Page Generator ─────────────────────────────────────────────

function generateEntityListPage(entity: FullStackEntity): string {
  const typeName = toPascal(entity.singularName);
  const pluralPascal = toPascal(entity.name);
  const idField = entity.identityField;

  const thHeaders = entity.fields
    .filter((f) => f.name !== "description" && f.name !== "content")
    .slice(0, 5)
    .map((f) => `<th className="px-4 py-3 text-left font-semibold text-slate-300">${f.label}</th>`)
    .join("\n                ");

  const tdCells = entity.fields
    .filter((f) => f.name !== "description" && f.name !== "content")
    .slice(0, 5)
    .map((f) => {
      if (f.type === "boolean") {
        return `<td className="px-4 py-3">
                  <span className={\`px-2 py-0.5 rounded text-[11px] font-mono \${item.${f.name} ? "bg-emerald-950 text-emerald-300 border border-emerald-800" : "bg-slate-800 text-slate-400"}\`}>
                    {item.${f.name} ? "Yes" : "No"}
                  </span>
                </td>`;
      }
      if (f.isIdentity) {
        return `<td className="px-4 py-3 font-mono font-semibold text-blue-400 text-xs">
                  {String(item.${f.name})}
                </td>`;
      }
      return `<td className="px-4 py-3 text-slate-300">{String(item.${f.name} ?? "")}</td>`;
    })
    .join("\n                ");

  return `import React, { useState, useEffect } from "react";
import type { ${typeName} } from "../api/types";
import * as api from "../api/client";
import { LoadingSpinner, EmptyState, ErrorAlert } from "../components/LoadingAndEmpty";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { Plus, Search, Eye, Edit2, Trash2 } from "lucide-react";

interface ${pluralPascal}ListProps {
  onNavigate: (route: string) => void;
  onNotify: (type: "success" | "error", message: string) => void;
}

export const ${pluralPascal}List: React.FC<${pluralPascal}ListProps> = ({ onNavigate, onNotify }) => {
  const [items, setItems] = useState<${typeName}[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [searchTerm, setSearchTerm] = useState("");
  const [deleteId, setDeleteId] = useState<string | number | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadRecords = async () => {
    setLoading(true);
    setError("");
    try {
      const data = await api.list${pluralPascal}(searchTerm ? { search: searchTerm } : undefined);
      setItems(data);
    } catch (err: any) {
      setError(err?.message || "Failed to load ${entity.displayName}");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadRecords();
  }, [searchTerm]);

  const handleDeleteConfirm = async () => {
    if (deleteId === null) return;
    setDeleting(true);
    try {
      await api.delete${typeName}(deleteId);
      onNotify("success", "Record successfully deleted.");
      setDeleteId(null);
      await loadRecords();
    } catch (err: any) {
      onNotify("error", err?.message || "Failed to delete record.");
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Action Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold text-white tracking-tight">${entity.displayName}</h1>
          <p className="text-sm text-slate-400 mt-1">${entity.description || `Manage and explore ${entity.name}`}</p>
        </div>
        ${
          entity.operations.includes("create")
            ? `<button
          type="button"
          onClick={() => onNavigate("/${entity.name}/create")}
          data-testid="create-new-button"
          className="inline-flex items-center gap-2 px-4 py-2.5 bg-blue-600 hover:bg-blue-500 text-white rounded-xl text-sm font-semibold transition shadow-lg shadow-blue-600/30 shrink-0"
        >
          <Plus className="w-4 h-4" />
          Create ${toPascal(entity.singularName)}
        </button>`
            : ""
        }
      </div>

      {/* Filter and Search Bar */}
      <div className="flex items-center gap-3 bg-slate-900 border border-slate-800 rounded-xl px-3.5 py-2">
        <Search className="w-4 h-4 text-slate-500" />
        <input
          type="text"
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
          placeholder="Search by keywords..."
          className="bg-transparent text-sm text-slate-100 placeholder-slate-500 outline-none w-full"
        />
      </div>

      {/* Content Area */}
      {error && <ErrorAlert message={error} onRetry={loadRecords} />}

      {loading ? (
        <LoadingSpinner message="Loading ${entity.displayName}..." />
      ) : items.length === 0 ? (
        <EmptyState
          title="No ${entity.displayName} Found"
          description={searchTerm ? "No records match your query." : "Get started by creating your first record."}
          actionLabel=${entity.operations.includes("create") ? `"Create ${toPascal(entity.singularName)}"` : "undefined"}
          onAction=${entity.operations.includes("create") ? `() => onNavigate("/${entity.name}/create")` : "undefined"}
        />
      ) : (
        <div className="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-950/80 border-b border-slate-800 text-xs uppercase tracking-wider font-semibold">
                <tr>
                  ${thHeaders}
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-medium">
                {items.map((item) => (
                  <tr key={String(item.${idField})} className="hover:bg-slate-800/40 transition">
                    ${tdCells}
                    <td className="px-4 py-3 text-right">
                      <div className="flex items-center justify-end gap-1">
                        ${
                          entity.operations.includes("read")
                            ? `<button
                          type="button"
                          onClick={() => onNavigate(\`/${entity.name}/\${item.${idField}}\`)}
                          data-testid="view-button"
                          className="p-1.5 text-slate-400 hover:text-blue-400 hover:bg-slate-800 rounded-lg transition"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>`
                            : ""
                        }
                        ${
                          entity.operations.includes("update")
                            ? `<button
                          type="button"
                          onClick={() => onNavigate(\`/${entity.name}/\${item.${idField}}/edit\`)}
                          data-testid="edit-button"
                          className="p-1.5 text-slate-400 hover:text-amber-400 hover:bg-slate-800 rounded-lg transition"
                          title="Edit"
                        >
                          <Edit2 className="w-4 h-4" />
                        </button>`
                            : ""
                        }
                        ${
                          entity.operations.includes("delete")
                            ? `<button
                          type="button"
                          onClick={() => setDeleteId(item.${idField})}
                          data-testid="delete-button"
                          className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-slate-800 rounded-lg transition"
                          title="Delete"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>`
                            : ""
                        }
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Delete Confirmation Dialog */}
      <ConfirmDialog
        isOpen={deleteId !== null}
        title="Delete Record"
        message="Are you sure you want to delete this record? This action writes permanently to SQLite and cannot be undone."
        confirmLabel="Confirm Delete"
        loading={deleting}
        onConfirm={handleDeleteConfirm}
        onCancel={() => setDeleteId(null)}
      />
    </div>
  );
};
`;
}

// ── 6. Entity Create/Edit Form Generator ──────────────────────────────────────

function generateEntityFormPage(entity: FullStackEntity, isEdit: boolean): string {
  const typeName = toPascal(entity.singularName);
  const pluralPascal = toPascal(entity.name);
  const idField = entity.identityField;
  const componentName = isEdit ? `Edit${typeName}` : `Create${typeName}`;

  const nonIdFields = entity.fields.filter((f) => !f.isIdentity);

  // Form input JSX fields
  const formInputs = nonIdFields
    .map((f) => {
      const fieldKey = f.name;
      const testId = `data-testid="input-${fieldKey}"`;

      if (f.type === "boolean") {
        return `        <div className="flex items-center gap-3 py-2">
          <input
            type="checkbox"
            id="${fieldKey}"
            name="${fieldKey}"
            checked={Boolean(formData.${fieldKey})}
            onChange={(e) => setFormData({ ...formData, ${fieldKey}: e.target.checked })}
            ${testId}
            className="w-4 h-4 rounded text-blue-600 focus:ring-blue-500 bg-slate-800 border-slate-700"
          />
          <label htmlFor="${fieldKey}" className="text-sm font-medium text-slate-200">
            ${f.label}
          </label>
        </div>`;
      }

      if (f.type === "integer" || f.type === "number") {
        return `        <div className="space-y-1.5">
          <label className="block text-sm font-medium text-slate-300">
            ${f.label} ${f.required ? '<span className="text-rose-400">*</span>' : ""}
          </label>
          <input
            type="number"
            value={formData.${fieldKey} ?? ""}
            onChange={(e) => setFormData({ ...formData, ${fieldKey}: e.target.value === "" ? undefined : Number(e.target.value) })}
            placeholder="${f.placeholder || `Enter ${f.label.toLowerCase()}`}"
            ${testId}
            required={${f.required}}
            className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-slate-100 text-sm focus:border-blue-500 outline-none transition"
          />
          {errors.${fieldKey} && <p className="text-xs text-rose-400">{errors.${fieldKey}}</p>}
        </div>`;
      }

      return `        <div className="space-y-1.5">
          <label className="block text-sm font-medium text-slate-300">
            ${f.label} ${f.required ? '<span className="text-rose-400">*</span>' : ""}
          </label>
          <input
            type="text"
            value={formData.${fieldKey} ?? ""}
            onChange={(e) => setFormData({ ...formData, ${fieldKey}: e.target.value })}
            placeholder="${f.placeholder || `Enter ${f.label.toLowerCase()}`}"
            ${testId}
            required={${f.required}}
            className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-slate-100 text-sm focus:border-blue-500 outline-none transition"
          />
          {errors.${fieldKey} && <p className="text-xs text-rose-400">{errors.${fieldKey}}</p>}
        </div>`;
    })
    .join("\n\n");

  const validationChecks = nonIdFields
    .filter((f) => f.required)
    .map(
      (f) => `    if (formData.${f.name} === undefined || formData.${f.name} === null || formData.${f.name} === "") {
      newErrors.${f.name} = "${f.label} is required";
      hasErrors = true;
    }`
    )
    .join("\n");

  return `import React, { useState, useEffect } from "react";
import type { Create${typeName}Input, Update${typeName}Input } from "../api/types";
import * as api from "../api/client";
import { ArrowLeft, Save } from "lucide-react";
import { LoadingSpinner } from "../components/LoadingAndEmpty";

interface ${componentName}Props {
  id?: string | number;
  onNavigate: (route: string) => void;
  onNotify: (type: "success" | "error", message: string) => void;
}

export const ${componentName}: React.FC<${componentName}Props> = ({ id, onNavigate, onNotify }) => {
  const [formData, setFormData] = useState<any>({});
  const [loading, setLoading] = useState(Boolean(id));
  const [submitting, setSubmitting] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});

  ${
    isEdit
      ? `useEffect(() => {
    if (!id) return;
    const fetchExisting = async () => {
      setLoading(true);
      try {
        const item = await api.get${typeName}(id);
        setFormData(item);
      } catch (err: any) {
        onNotify("error", err?.message || "Failed to load record for editing");
        onNavigate("/${entity.name}");
      } finally {
        setLoading(false);
      }
    };
    fetchExisting();
  }, [id]);`
      : ""
  }

  const validate = () => {
    const newErrors: Record<string, string> = {};
    let hasErrors = false;
${validationChecks}
    setErrors(newErrors);
    return !hasErrors;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!validate()) return;

    setSubmitting(true);
    try {
      ${
        isEdit
          ? `await api.update${typeName}(id!, formData as Update${typeName}Input);
      onNotify("success", "${typeName} updated successfully!");`
          : `await api.create${typeName}(formData as Create${typeName}Input);
      onNotify("success", "${typeName} created successfully!");`
      }
      onNavigate("/${entity.name}");
    } catch (err: any) {
      onNotify("error", err?.message || "Operation failed.");
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) return <LoadingSpinner message="Loading record..." />;

  return (
    <div className="max-w-2xl mx-auto space-y-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={() => onNavigate("/${entity.name}")}
          className="p-2 bg-slate-900 border border-slate-800 rounded-xl text-slate-400 hover:text-white transition"
        >
          <ArrowLeft className="w-5 h-5" />
        </button>
        <div>
          <h1 className="text-2xl font-extrabold text-white tracking-tight">
            ${isEdit ? `Edit ${typeName}` : `Create New ${typeName}`}
          </h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Fill the fields below to ${isEdit ? "update" : "persist"} this record.
          </p>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-5">
${formInputs}

        <div className="flex justify-end gap-3 pt-4 border-t border-slate-800">
          <button
            type="button"
            onClick={() => onNavigate("/${entity.name}")}
            className="px-4 py-2.5 rounded-xl text-sm font-medium text-slate-300 hover:bg-slate-800 transition"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            data-testid="submit-form-button"
            className="inline-flex items-center gap-2 px-5 py-2.5 bg-blue-600 hover:bg-blue-500 text-white rounded-xl text-sm font-semibold transition shadow-lg shadow-blue-600/30 disabled:opacity-50"
          >
            <Save className="w-4 h-4" />
            {submitting ? "Saving..." : "${isEdit ? `Save Changes` : `Create ${typeName}`}"}
          </button>
        </div>
      </form>
    </div>
  );
};
`;
}

// ── 7. Entity Detail View Generator ───────────────────────────────────────────

function generateEntityDetailPage(entity: FullStackEntity): string {
  const typeName = toPascal(entity.singularName);
  const idField = entity.identityField;

  const fieldRows = entity.fields
    .map(
      (f) => `          <div className="p-4 bg-slate-950/60 rounded-xl border border-slate-800/80">
            <div className="text-xs font-mono uppercase tracking-wider text-slate-400 mb-1">${f.label}</div>
            <div className="text-sm font-medium text-slate-200">
              {String(item.${f.name} ?? "—")}
            </div>
          </div>`
    )
    .join("\n");

  return `import React, { useState, useEffect } from "react";
import type { ${typeName} } from "../api/types";
import * as api from "../api/client";
import { ArrowLeft, Edit2 } from "lucide-react";
import { LoadingSpinner, ErrorAlert } from "../components/LoadingAndEmpty";

interface ${typeName}DetailProps {
  id: string | number;
  onNavigate: (route: string) => void;
  onNotify: (type: "success" | "error", message: string) => void;
}

export const ${typeName}Detail: React.FC<${typeName}DetailProps> = ({ id, onNavigate, onNotify }) => {
  const [item, setItem] = useState<${typeName} | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const loadItem = async () => {
      setLoading(true);
      setError("");
      try {
        const data = await api.get${typeName}(id);
        setItem(data);
      } catch (err: any) {
        setError(err?.message || "Record not found");
      } finally {
        setLoading(false);
      }
    };
    loadItem();
  }, [id]);

  if (loading) return <LoadingSpinner message="Loading details..." />;
  if (error || !item) return <ErrorAlert message={error || "Not found"} onRetry={() => onNavigate("/${entity.name}")} />;

  return (
    <div className="max-w-3xl mx-auto space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => onNavigate("/${entity.name}")}
            className="p-2 bg-slate-900 border border-slate-800 rounded-xl text-slate-400 hover:text-white transition"
          >
            <ArrowLeft className="w-5 h-5" />
          </button>
          <div>
            <h1 className="text-2xl font-extrabold text-white tracking-tight">${typeName} Details</h1>
            <span className="text-xs font-mono text-blue-400">ID: {String(item.${idField})}</span>
          </div>
        </div>
        ${
          entity.operations.includes("update")
            ? `<button
          type="button"
          onClick={() => onNavigate(\`/${entity.name}/\${item.${idField}}/edit\`)}
          className="inline-flex items-center gap-2 px-4 py-2 bg-amber-600/20 text-amber-300 border border-amber-600/30 hover:bg-amber-600/30 rounded-xl text-sm font-semibold transition"
        >
          <Edit2 className="w-4 h-4" />
          Edit Record
        </button>`
            : ""
        }
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl grid grid-cols-1 md:grid-cols-2 gap-4">
${fieldRows}
      </div>
    </div>
  );
};
`;
}

// ── 8. Navigation & Master Layout ─────────────────────────────────────────────

function generateAppRouter(def: FullStackDefinition): string {
  const pageImports: string[] = [`import { Dashboard } from "./pages/Dashboard";`];

  for (const entity of def.entities) {
    const typeName = toPascal(entity.singularName);
    const pluralPascal = toPascal(entity.name);
    if (entity.operations.includes("list")) {
      pageImports.push(`import { ${pluralPascal}List } from "./pages/${pluralPascal}List";`);
    }
    if (entity.operations.includes("create")) {
      pageImports.push(`import { Create${typeName} } from "./pages/Create${typeName}";`);
    }
    if (entity.operations.includes("update")) {
      pageImports.push(`import { Edit${typeName} } from "./pages/Edit${typeName}";`);
    }
    if (entity.operations.includes("read")) {
      pageImports.push(`import { ${typeName}Detail } from "./pages/${typeName}Detail";`);
    }
  }

  const navItems = def.pages
    .filter((p) => p.showInNav)
    .map((p) => `{ title: "${p.title}", route: "${p.route}", icon: "${p.icon || "Layers"}" }`)
    .join(",\n    ");

  // Conditional route rendering blocks
  const routeConditions: string[] = [
    `  if (currentRoute === "/") {
    return <Dashboard onNavigate={navigate} />;
  }`,
  ];

  for (const entity of def.entities) {
    const typeName = toPascal(entity.singularName);
    const pluralPascal = toPascal(entity.name);

    if (entity.operations.includes("list")) {
      routeConditions.push(
        `  if (currentRoute === "/${entity.name}") {
    return <${pluralPascal}List onNavigate={navigate} onNotify={addToast} />;
  }`
      );
    }

    if (entity.operations.includes("create")) {
      routeConditions.push(
        `  if (currentRoute === "/${entity.name}/create") {
    return <Create${typeName} onNavigate={navigate} onNotify={addToast} />;
  }`
      );
    }

    if (entity.operations.includes("update")) {
      routeConditions.push(
        `  if (currentRoute.startsWith("/${entity.name}/") && currentRoute.endsWith("/edit")) {
    const editId = currentRoute.replace("/${entity.name}/", "").replace("/edit", "");
    return <Edit${typeName} id={editId} onNavigate={navigate} onNotify={addToast} />;
  }`
      );
    }

    if (entity.operations.includes("read")) {
      routeConditions.push(
        `  if (currentRoute.startsWith("/${entity.name}/")) {
    const detailId = currentRoute.replace("/${entity.name}/", "");
    return <${typeName}Detail id={detailId} onNavigate={navigate} onNotify={addToast} />;
  }`
      );
    }
  }

  return `import React, { useState } from "react";
${pageImports.join("\n")}
import { NotificationContainer, type ToastMessage } from "./components/Notification";
import { LayoutDashboard, Database, Layers, Sparkles } from "lucide-react";

const NAV_ITEMS = [
    ${navItems}
];

export function App() {
  const [currentRoute, setCurrentRoute] = useState("/");
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const addToast = (type: "success" | "error" | "info", message: string) => {
    const id = "toast-" + Date.now() + "-" + Math.random().toString(36).slice(2, 6);
    setToasts((prev) => [...prev, { id, type, message }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  };

  const navigate = (route: string) => {
    setCurrentRoute(route);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const renderContent = () => {
${routeConditions.join("\n\n")}
    return (
      <div className="p-12 text-center text-slate-400">
        <h2 className="text-xl font-bold text-white mb-2">Page Not Found</h2>
        <p className="mb-4">The route {currentRoute} does not exist.</p>
        <button
          onClick={() => navigate("/")}
          className="px-4 py-2 bg-blue-600 text-white rounded-xl text-sm"
        >
          Return to Dashboard
        </button>
      </div>
    );
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col md:flex-row font-sans">
      {/* Sidebar Navigation */}
      <aside className="w-full md:w-64 bg-slate-900 border-r border-slate-800 p-5 shrink-0 flex flex-col">
        <div className="flex items-center gap-2.5 pb-6 border-b border-slate-800 mb-6">
          <div className="w-8 h-8 rounded-xl bg-blue-600 flex items-center justify-center text-white font-black shadow-lg shadow-blue-600/30">
            AF
          </div>
          <div>
            <div className="font-extrabold text-sm tracking-tight text-white">${def.name}</div>
            <div className="text-[10px] font-mono text-slate-400">Full-Stack App</div>
          </div>
        </div>

        <nav className="space-y-1 flex-1">
          {NAV_ITEMS.map((item) => {
            const isActive = currentRoute === item.route;
            return (
              <button
                key={item.route}
                type="button"
                onClick={() => navigate(item.route)}
                className={\`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition text-left \${
                  isActive
                    ? "bg-blue-600 text-white shadow-lg shadow-blue-600/30 font-semibold"
                    : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60"
                }\`}
              >
                <Database className="w-4 h-4 shrink-0" />
                <span>{item.title}</span>
              </button>
            );
          })}
        </nav>

        <div className="pt-4 border-t border-slate-800/80 text-[11px] text-slate-500 font-mono">
          Persistent SQLite Connected
        </div>
      </aside>

      {/* Main Content View */}
      <main className="flex-1 p-6 md:p-10 max-w-7xl w-full mx-auto overflow-y-auto">
        {renderContent()}
      </main>

      {/* Toast Notifications */}
      <NotificationContainer
        notifications={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
export default App;
`;
}

// ── 9. Package.json, Vite & Tailwind Configs ──────────────────────────────────

function generateFrontendPackageJson(def: FullStackDefinition): string {
  return JSON.stringify(
    {
      name: `${def.slug}-frontend`,
      private: true,
      version: "1.0.0",
      type: "module",
      scripts: {
        dev: "vite",
        build: "tsc && vite build",
        preview: "vite preview",
        test: "vitest run",
      },
      dependencies: {
        react: "^19.0.0",
        "react-dom": "^19.0.0",
        "lucide-react": "^1.75.0",
      },
      devDependencies: {
        "@types/react": "^19.0.0",
        "@types/react-dom": "^19.0.0",
        "@vitejs/plugin-react": "^4.3.4",
        autoprefixer: "^10.4.20",
        postcss: "^8.4.49",
        tailwindcss: "^3.4.17",
        typescript: "^5.6.3",
        vite: "^6.0.7",
        vitest: "^2.1.8",
      },
    },
    null,
    2
  );
}

function generateViteConfig(): string {
  return `import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://localhost:3001",
        changeOrigin: true,
      },
    },
  },
  test: {
    environment: "happy-dom",
    globals: true,
  },
});
`;
}

function generateTsConfig(): string {
  return JSON.stringify(
    {
      compilerOptions: {
        target: "ES2022",
        useDefineForClassFields: true,
        lib: ["ES2022", "DOM", "DOM.Iterable"],
        module: "ESNext",
        skipLibCheck: true,
        moduleResolution: "bundler",
        allowImportingTsExtensions: false,
        resolveJsonModule: true,
        isolatedModules: true,
        noEmit: true,
        jsx: "react-jsx",
        strict: true,
        noUnusedLocals: false,
        noUnusedParameters: false,
        noFallthroughCasesInSwitch: true,
      },
      include: ["src"],
    },
    null,
    2
  );
}

function generateTailwindConfig(): string {
  return `/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {},
  },
  plugins: [],
};
`;
}

function generatePostcssConfig(): string {
  return `export default {
  plugins: {
    tailwindcss: {},
    autoprefixer: {},
  },
};
`;
}

function generateIndexHtml(def: FullStackDefinition): string {
  return `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>${def.name}</title>
  </head>
  <body class="bg-slate-950 text-slate-100 antialiased">
    <div id="root"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>
`;
}

function generateIndexCss(): string {
  return `@tailwind base;
@tailwind components;
@tailwind utilities;

body {
  margin: 0;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
  background-color: #020617;
  color: #f8fafc;
}
`;
}

function generateMainTsx(): string {
  return `import React from "react";
import ReactDOM from "react-dom/client";
import { App } from "./App";
import "./index.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
`;
}

// ── Master Frontend Generator Entry ───────────────────────────────────────────

export function generateFrontendProject(def: FullStackDefinition): GeneratedFile[] {
  const files: GeneratedFile[] = [];

  // Root frontend configs
  files.push({ path: "frontend/package.json", content: generateFrontendPackageJson(def) });
  files.push({ path: "frontend/vite.config.ts", content: generateViteConfig() });
  files.push({ path: "frontend/tsconfig.json", content: generateTsConfig() });
  files.push({ path: "frontend/tailwind.config.js", content: generateTailwindConfig() });
  files.push({ path: "frontend/postcss.config.js", content: generatePostcssConfig() });
  files.push({ path: "frontend/index.html", content: generateIndexHtml(def) });

  // Source files
  files.push({ path: "frontend/src/index.css", content: generateIndexCss() });
  files.push({ path: "frontend/src/main.tsx", content: generateMainTsx() });
  files.push({ path: "frontend/src/api/types.ts", content: generateTypesTs(def) });
  files.push({ path: "frontend/src/api/client.ts", content: generateApiClient(def) });

  // Reusable components
  files.push({ path: "frontend/src/components/Notification.tsx", content: generateNotificationComponent() });
  files.push({ path: "frontend/src/components/LoadingAndEmpty.tsx", content: generateLoadingAndEmptyComponents() });
  files.push({ path: "frontend/src/components/ConfirmDialog.tsx", content: generateConfirmDialog() });

  // Pages
  files.push({ path: "frontend/src/pages/Dashboard.tsx", content: generateDashboardPage(def) });

  for (const entity of def.entities) {
    const typeName = toPascal(entity.singularName);
    const pluralPascal = toPascal(entity.name);

    if (entity.operations.includes("list")) {
      files.push({
        path: `frontend/src/pages/${pluralPascal}List.tsx`,
        content: generateEntityListPage(entity),
      });
    }

    if (entity.operations.includes("create")) {
      files.push({
        path: `frontend/src/pages/Create${typeName}.tsx`,
        content: generateEntityFormPage(entity, false),
      });
    }

    if (entity.operations.includes("update")) {
      files.push({
        path: `frontend/src/pages/Edit${typeName}.tsx`,
        content: generateEntityFormPage(entity, true),
      });
    }

    if (entity.operations.includes("read")) {
      files.push({
        path: `frontend/src/pages/${typeName}Detail.tsx`,
        content: generateEntityDetailPage(entity),
      });
    }
  }

  // App Master View / Router
  files.push({ path: "frontend/src/App.tsx", content: generateAppRouter(def) });

  return files;
}
