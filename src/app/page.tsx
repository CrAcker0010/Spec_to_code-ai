import Link from "next/link";
import {
  ArrowRight,
  Code2,
  Layers,
  ShieldCheck,
  Sparkles,
  Cpu,
  Terminal,
  FileCode2,
  CheckCircle2,
  Lock,
  Database,
  Workflow,
} from "lucide-react";

const modules = [
  {
    number: "01",
    title: "API Generator",
    description:
      "Transform natural language requirements into structured API specifications and downloadable backend applications.",
    href: "/generate",
    cta: "Open API Generator",
    icon: Code2,
    highlights: [
      "OpenAPI 3.1 specification synthesis",
      "Express.js project code generation",
      "Local Ollama or external API models",
      "Downloadable ZIP & endpoint inspector",
    ],
  },
  {
    number: "02",
    title: "API Generator with Frontend",
    description:
      "Generate complete applications with frontend interfaces, backend APIs and persistent databases.",
    href: "/generate-fullstack",
    cta: "Open Full-Stack Generator",
    icon: Layers,
    highlights: [
      "AI-planned React UI & Express routes",
      "Persistent SQLite schema & queries",
      "Simulated application preview workspace",
      "Automated backend & contract verification",
    ],
  },
  {
    number: "03",
    title: "API Tester",
    description:
      "Discover, validate and evaluate APIs through automated functional, contract and security testing.",
    href: "/audit",
    cta: "Open API Tester",
    icon: ShieldCheck,
    highlights: [
      "OpenAPI, URL probe & manual discovery",
      "Functional suites & schema validation",
      "Evidence-based OWASP API security scans",
      "Consolidated JSON & Markdown reports",
    ],
  },
];

const workflowStages = [
  {
    step: "01",
    label: "Natural Language",
    detail: "Describe resources, fields & domain rules",
    icon: Terminal,
  },
  {
    step: "02",
    label: "AI Processing",
    detail: "Local Ollama or API schema synthesis",
    icon: Cpu,
  },
  {
    step: "03",
    label: "Code Generation",
    detail: "OpenAPI, Express.js, React & SQLite",
    icon: FileCode2,
  },
  {
    step: "04",
    label: "Verification",
    detail: "Build, contract & persistence checks",
    icon: CheckCircle2,
  },
  {
    step: "05",
    label: "API Testing",
    detail: "Functional & OWASP security auditing",
    icon: Lock,
  },
];

const technologies = [
  { name: "Next.js", role: "Full-stack React framework & API routes" },
  { name: "React", role: "Component architecture & interactive UI" },
  { name: "TypeScript", role: "Strict end-to-end static typing" },
  { name: "Ollama", role: "Free, local AI model inference engine" },
  { name: "Express.js", role: "Generated REST API runtime" },
  { name: "SQLite", role: "Embedded persistent relational storage" },
  { name: "OpenAPI", role: "Contract schemas & endpoint discovery" },
  { name: "Tailwind CSS", role: "Design system & responsive layouts" },
];

export default function Home() {
  return (
    <div className="bg-[#090D18] text-[#F8FAFC]">
      {/* ── Hero Section ── */}
      <section className="relative overflow-hidden border-b border-[#263247]">
        <div className="absolute inset-0 bg-tech-grid opacity-60 pointer-events-none" />
        <div
          className="absolute inset-x-0 top-0 h-96 pointer-events-none"
          style={{
            background:
              "radial-gradient(ellipse 70% 60% at 50% 0%, rgba(99, 102, 241, 0.16), transparent)",
          }}
        />

        <div className="relative mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-16 lg:py-24">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
            <div className="lg:col-span-7 space-y-6">
              <div className="inline-flex items-center gap-2 rounded-full border border-[#263247] bg-[#111827] px-3.5 py-1.5 text-xs font-medium text-[#22D3EE]">
                <Sparkles size={14} className="text-[#6366F1]" />
                <span>From Natural Language to Intelligent Software</span>
              </div>

              <div className="space-y-3">
                <h1 className="text-4xl sm:text-5xl lg:text-6xl font-bold tracking-tight text-[#F8FAFC]">
                  Build. Generate.{" "}
                  <span className="bg-gradient-to-r from-[#6366F1] to-[#22D3EE] bg-clip-text text-transparent">
                    Test.
                  </span>
                </h1>
                <p className="text-xl sm:text-2xl font-semibold text-[#F8FAFC]/90">
                  Transform your ideas into intelligent software.
                </p>
              </div>

              <p className="max-w-2xl text-sm sm:text-base leading-relaxed text-[#94A3B8]">
                Generate production-oriented REST APIs, create full-stack applications, and evaluate API functionality and security through one unified AI-powered platform.
              </p>

              <p className="text-xs text-[#94A3B8]/90 max-w-xl">
                An AI-powered platform for API generation, full-stack application development, and automated API testing.
              </p>

              <div className="flex flex-wrap items-center gap-3.5 pt-2">
                <Link
                  href="/generate"
                  className="inline-flex items-center gap-2 rounded-xl bg-[#6366F1] hover:bg-[#5558E6] px-6 py-3 text-sm font-semibold text-white transition-colors shadow-sm"
                >
                  <span>Start Generating</span>
                  <ArrowRight size={16} />
                </Link>
                <Link
                  href="/audit"
                  className="inline-flex items-center gap-2 rounded-xl border border-[#263247] bg-[#111827] hover:bg-[#182235] hover:border-[#22D3EE]/50 px-6 py-3 text-sm font-semibold text-[#F8FAFC] transition-colors"
                >
                  <ShieldCheck size={16} className="text-[#22D3EE]" />
                  <span>Test an API</span>
                </Link>
              </div>
            </div>

            {/* Technical Architectural Preview Card */}
            <div className="lg:col-span-5">
              <div className="rounded-xl border border-[#263247] bg-[#111827] shadow-2xl overflow-hidden">
                <div className="flex items-center justify-between border-b border-[#263247] bg-[#182235] px-4 py-2.5">
                  <div className="flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-full bg-[#EF4444]/80" />
                    <span className="h-2.5 w-2.5 rounded-full bg-[#F59E0B]/80" />
                    <span className="h-2.5 w-2.5 rounded-full bg-[#22C55E]/80" />
                  </div>
                  <span className="font-mono text-[11px] text-[#94A3B8]">
                    spec-to-code-pipeline.json
                  </span>
                  <span className="rounded px-1.5 py-0.5 font-mono text-[10px] bg-[#6366F1]/15 text-[#22D3EE]">
                    OpenAPI 3.1
                  </span>
                </div>
                <pre className="p-4 sm:p-5 font-mono text-xs leading-relaxed text-[#F8FAFC] overflow-x-auto">
                  <code>
                    <span className="text-[#94A3B8]">{"// Natural Language Specification\n"}</span>
                    <span className="text-[#22D3EE]">{"\"Create an inventory API with SKU, stock, and alerts\""}</span>
                    {"\n\n"}
                    <span className="text-[#94A3B8]">{"// Synthesized Artifacts\n"}</span>
                    <span className="text-[#6366F1]">{"{"}</span>
                    {"\n"}
                    {"  "}
                    <span className="text-[#22D3EE]">{'"spec"'}</span>:{" "}
                    <span className="text-[#22C55E]">{'"openapi.json (REST CRUD + Schemas)"'}</span>,{"\n"}
                    {"  "}
                    <span className="text-[#22D3EE]">{'"backend"'}</span>:{" "}
                    <span className="text-[#22C55E]">{'"Express.js + SQLite Persistence"'}</span>,{"\n"}
                    {"  "}
                    <span className="text-[#22D3EE]">{'"frontend"'}</span>:{" "}
                    <span className="text-[#22C55E]">{'"React + TypeScript Workspace"'}</span>,{"\n"}
                    {"  "}
                    <span className="text-[#22D3EE]">{'"security"'}</span>:{" "}
                    <span className="text-[#22C55E]">{'"OWASP API Top 10 Audit Ready"'}</span>
                    {"\n"}
                    <span className="text-[#6366F1]">{"}"}</span>
                  </code>
                </pre>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ── Three Primary Module Cards ── */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-16">
        <div className="mb-10 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div>
            <span className="text-xs font-semibold uppercase tracking-wider text-[#22D3EE]">
              Core Workspaces
            </span>
            <h2 className="mt-1 text-2xl sm:text-3xl font-bold text-[#F8FAFC]">
              Three Integrated Engineering Modules
            </h2>
          </div>
          <p className="text-xs sm:text-sm text-[#94A3B8] max-w-md">
            Move seamlessly from natural language requirements to full-stack code generation and automated security verification.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {modules.map((mod) => {
            const Icon = mod.icon;
            return (
              <div
                key={mod.href}
                className="group flex flex-col justify-between rounded-xl border border-[#263247] bg-[#111827] p-6 hover:border-[#6366F1]/70 transition-colors"
              >
                <div>
                  <div className="flex items-center justify-between mb-5">
                    <div className="inline-flex rounded-xl border border-[#263247] bg-[#182235] p-3 text-[#22D3EE]">
                      <Icon size={22} />
                    </div>
                    <span className="font-mono text-xs font-semibold text-[#94A3B8]">
                      MODULE {mod.number}
                    </span>
                  </div>

                  <h3 className="text-xl font-bold text-[#F8FAFC]">{mod.title}</h3>
                  <p className="mt-2.5 text-sm leading-relaxed text-[#94A3B8]">
                    {mod.description}
                  </p>

                  <ul className="mt-5 space-y-2 border-t border-[#263247] pt-4">
                    {mod.highlights.map((item) => (
                      <li key={item} className="flex items-center gap-2 text-xs text-[#94A3B8]">
                        <CheckCircle2 size={13} className="text-[#22C55E] shrink-0" />
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="mt-6 pt-2">
                  <Link
                    href={mod.href}
                    className="inline-flex w-full items-center justify-between rounded-lg border border-[#263247] bg-[#182235] px-4 py-2.5 text-xs font-semibold text-[#F8FAFC] group-hover:bg-[#6366F1] group-hover:border-[#6366F1] transition-colors"
                  >
                    <span>{mod.cta}</span>
                    <ArrowRight size={15} className="transition-transform group-hover:translate-x-0.5" />
                  </Link>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* ── Workflow Section ── */}
      <section className="border-y border-[#263247] bg-[#111827]/50 py-14">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="mb-8 flex items-center gap-2">
            <Workflow size={16} className="text-[#6366F1]" />
            <span className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8]">
              End-to-End Pipeline
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
            {workflowStages.map((stage, idx) => {
              const Icon = stage.icon;
              return (
                <div
                  key={stage.step}
                  className="relative rounded-xl border border-[#263247] bg-[#111827] p-4 flex flex-col justify-between"
                >
                  <div>
                    <div className="flex items-center justify-between mb-3">
                      <span className="inline-flex rounded-lg bg-[#182235] p-2 text-[#22D3EE]">
                        <Icon size={16} />
                      </span>
                      <span className="font-mono text-xs text-[#6366F1] font-semibold">
                        {stage.step}
                      </span>
                    </div>
                    <h3 className="text-sm font-semibold text-[#F8FAFC]">{stage.label}</h3>
                    <p className="mt-1 text-xs text-[#94A3B8]">{stage.detail}</p>
                  </div>
                  {idx < workflowStages.length - 1 && (
                    <div className="hidden lg:flex items-center justify-end mt-2 text-[#263247]">
                      <ArrowRight size={14} className="text-[#6366F1]/60" />
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* ── Technology Section ── */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-14">
        <div className="mb-8">
          <span className="text-xs font-semibold uppercase tracking-wider text-[#22D3EE]">
            Platform Architecture
          </span>
          <h2 className="mt-1 text-xl sm:text-2xl font-bold text-[#F8FAFC]">
            Built with Proven Developer Technologies
          </h2>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
          {technologies.map((tech) => (
            <div
              key={tech.name}
              className="rounded-xl border border-[#263247] bg-[#111827] p-4 hover:border-[#6366F1]/40 transition-colors"
            >
              <div className="flex items-center gap-2 font-mono text-sm font-semibold text-[#F8FAFC]">
                <Database size={14} className="text-[#6366F1] shrink-0" />
                <span>{tech.name}</span>
              </div>
              <p className="mt-1.5 text-xs text-[#94A3B8] leading-snug">{tech.role}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
