/**
 * API Forge — FullStack Application Definition Types & Zod Schemas
 *
 * Defines the complete, validated schema for generating full-stack applications:
 * - Application metadata, theme, and storage configurations
 * - Entities, fields, relationships, and identity parameters
 * - Pages, navigation, forms, and data tables
 * - API operation bindings
 * - User workflows for end-to-end and frontend testing
 */

import { z } from "zod";

// ── Field & Entity Definitions ────────────────────────────────────────────────

export const FieldTypeSchema = z.enum([
  "string",
  "integer",
  "number",
  "boolean",
  "date",
  "enum",
  "text",
  "email",
]);
export type FieldType = z.infer<typeof FieldTypeSchema>;

export const FullStackFieldSchema = z.object({
  name: z.string().min(1),
  label: z.string().min(1),
  type: FieldTypeSchema,
  required: z.boolean().optional().default(false),
  enumValues: z.array(z.string()).optional(),
  min: z.number().optional(),
  max: z.number().optional(),
  minLength: z.number().optional(),
  maxLength: z.number().optional(),
  defaultValue: z.unknown().optional(),
  placeholder: z.string().optional(),
  helpText: z.string().optional(),
  isIdentity: z.boolean().optional().default(false),
  isRelationship: z.boolean().optional().default(false),
  relatedEntity: z.string().optional(),
});
export type FullStackField = z.infer<typeof FullStackFieldSchema>;

export const EntityOperationSchema = z.enum([
  "create",
  "read",
  "update",
  "delete",
  "list",
]);
export type EntityOperation = z.infer<typeof EntityOperationSchema>;

export const EntityRelationshipSchema = z.object({
  type: z.enum(["one-to-many", "many-to-one", "one-to-one"]),
  targetEntity: z.string().min(1),
  foreignKey: z.string().min(1),
  displayField: z.string().optional(),
});
export type EntityRelationship = z.infer<typeof EntityRelationshipSchema>;

export const FullStackEntitySchema = z.object({
  name: z.string().min(1), // plural lowercase, e.g. "books", "orders"
  singularName: z.string().min(1), // singular lowercase, e.g. "book", "order"
  displayName: z.string().min(1), // Display title, e.g. "Books"
  description: z.string().default(""),
  identityField: z.string().min(1).default("id"),
  identityType: z.enum(["string", "integer", "uuid"]).default("string"),
  fields: z.array(FullStackFieldSchema).min(1),
  operations: z.array(EntityOperationSchema).min(1),
  relationships: z.array(EntityRelationshipSchema).default([]),
});
export type FullStackEntity = z.infer<typeof FullStackEntitySchema>;

// ── Frontend View & Page Definitions ──────────────────────────────────────────

export const PageTypeSchema = z.enum([
  "dashboard",
  "list",
  "detail",
  "create",
  "edit",
  "custom",
]);
export type PageType = z.infer<typeof PageTypeSchema>;

export const TableColumnSchema = z.object({
  field: z.string().min(1),
  header: z.string().min(1),
  sortable: z.boolean().default(true),
  filterable: z.boolean().default(false),
  format: z.enum(["text", "number", "date", "badge", "boolean"]).default("text"),
});
export type TableColumn = z.infer<typeof TableColumnSchema>;

export const FormFieldConfigSchema = z.object({
  field: z.string().min(1),
  label: z.string().min(1),
  component: z.enum(["text", "number", "textarea", "select", "checkbox", "date"]),
  required: z.boolean().default(false),
  placeholder: z.string().optional(),
  validationMessage: z.string().optional(),
  options: z.array(z.string()).optional(),
});
export type FormFieldConfig = z.infer<typeof FormFieldConfigSchema>;

export const FrontendPageSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  route: z.string().min(1), // e.g. "/", "/books", "/books/create", "/books/:id"
  type: PageTypeSchema,
  entityName: z.string().optional(),
  navigationOrder: z.number().int().default(0),
  showInNav: z.boolean().default(true),
  icon: z.string().optional(), // Lucide icon name, e.g. "BookOpen", "LayoutDashboard"
  columns: z.array(TableColumnSchema).optional(),
  formFields: z.array(FormFieldConfigSchema).optional(),
});
export type FrontendPage = z.infer<typeof FrontendPageSchema>;

// ── API Bindings & Workflows ──────────────────────────────────────────────────

export const ApiBindingActionSchema = z.enum([
  "list",
  "get",
  "create",
  "update",
  "delete",
  "search",
]);
export type ApiBindingAction = z.infer<typeof ApiBindingActionSchema>;

export const ApiBindingSchema = z.object({
  action: ApiBindingActionSchema,
  entityName: z.string().min(1),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  endpoint: z.string().min(1), // e.g. "/api/books", "/api/books/:id"
  pathParams: z.array(z.string()).optional().default([]),
  queryParams: z.array(z.string()).optional().default([]),
  expectedSuccessStatus: z.number().int().default(200),
  requestFields: z.array(z.string()).optional(),
  responseFields: z.array(z.string()).optional(),
});
export type ApiBinding = z.infer<typeof ApiBindingSchema>;

export const WorkflowStepSchema = z.object({
  id: z.string().min(1),
  action: z.enum([
    "navigate",
    "click",
    "fill",
    "select",
    "submit",
    "verify-text",
    "verify-element",
    "reload-page",
  ]),
  target: z.string().min(1), // CSS selector, test-id, or route
  value: z.string().optional(),
  description: z.string(),
});
export type WorkflowStep = z.infer<typeof WorkflowStepSchema>;

export const UserWorkflowSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  description: z.string(),
  entityName: z.string(),
  steps: z.array(WorkflowStepSchema).min(1),
});
export type UserWorkflow = z.infer<typeof UserWorkflowSchema>;

// ── Theme & Storage Configuration ─────────────────────────────────────────────

export const ThemePreferenceSchema = z.object({
  primaryColor: z.enum(["blue", "indigo", "emerald", "violet", "cyan", "slate"]).default("blue"),
  mode: z.enum(["dark", "light", "system"]).default("dark"),
  layoutStyle: z.enum(["sidebar", "top-nav"]).default("sidebar"),
});
export type ThemePreference = z.infer<typeof ThemePreferenceSchema>;

export const StorageOptionSchema = z.object({
  type: z.enum(["sqlite", "in-memory"]).default("sqlite"),
  databaseFileName: z.string().default("data.sqlite"),
  tableNamePrefix: z.string().default(""),
});
export type StorageOption = z.infer<typeof StorageOptionSchema>;

export const AuthConfigSchema = z.object({
  enabled: z.boolean().default(false),
  type: z.enum(["none", "bearer", "basic", "session"]).default("none"),
  roles: z.array(z.string()).default([]),
  loginRoute: z.string().default("/login"),
});
export type AuthConfig = z.infer<typeof AuthConfigSchema>;

// ── Master FullStack Application Definition ───────────────────────────────────

export const FullStackDefinitionSchema = z.object({
  name: z.string().min(1),
  slug: z.string().min(1),
  description: z.string().default(""),
  version: z.string().default("1.0.0"),
  entities: z.array(FullStackEntitySchema).min(1),
  pages: z.array(FrontendPageSchema).min(1),
  apiBindings: z.array(ApiBindingSchema).min(1),
  workflows: z.array(UserWorkflowSchema).default([]),
  theme: ThemePreferenceSchema.default({
    primaryColor: "blue",
    mode: "dark",
    layoutStyle: "sidebar",
  }),
  storage: StorageOptionSchema.default({
    type: "sqlite",
    databaseFileName: "app.sqlite",
    tableNamePrefix: "",
  }),
  auth: AuthConfigSchema.default({
    enabled: false,
    type: "none",
    roles: [],
    loginRoute: "/login",
  }),
  transparency: z.any().optional(),
});
export type FullStackDefinition = z.infer<typeof FullStackDefinitionSchema>;
