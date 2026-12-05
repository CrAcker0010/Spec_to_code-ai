# Spec to Code AI

**From Natural Language to Intelligent Software**

An AI-powered platform for API generation, full-stack application development, and automated API testing.

---

## Core Modules

### 1. API Generator (`/generate`)
Transform natural language requirements into structured OpenAPI 3.1 specifications and downloadable Express.js backend applications.
- Supports local free inference via **Ollama Model** (`http://localhost:11434`, default `qwen2.5-coder:3b`) with automatic installed model discovery.
- Supports optional external **API** configuration with session-only in-memory credential handling and internal protocol resolution.
- Generates downloadable ZIP archives and hands off OpenAPI contracts directly to the API Tester.

### 2. API Generator with Frontend (`/generate-fullstack`)
Generate complete applications with React + TypeScript frontend interfaces, Express.js backend APIs, persistent SQLite databases, and automated verification suites.
- AI-assisted backend entity modeling and frontend page/workflow planning.
- Interactive browser-framed **Simulated Application Preview** with responsive viewport switching.
- Automated runtime verification covering backend builds, API functional suites, OpenAPI contract checks, and SQLite persistence workflows.

### 3. API Tester (`/audit`)
Discover, validate, and evaluate REST APIs through automated functional, contract, and OWASP security testing:
- **API Discovery:** OpenAPI 3.0/3.1 JSON & YAML import, automatic URL probing, and manual endpoint modeling.
- **Functional Testing:** Sequential CRUD test suites with request chaining and custom request builder.
- **Contract Testing:** Strict OpenAPI response schema & status conformance validation.
- **Security Scanner:** Authentication (API2), Authorization / BOLA / BFLA / BOPLA (API1/3/5), Injection & Input Validation, Sensitive Data Exposure, Security Misconfiguration (API8), and Bounded Resource Consumption / Rate Limiting (API4).
- **Reports:** Empirical execution metrics with JSON and Markdown report exports.

---

## Tech Stack

- **Framework:** Next.js 16, React 19, TypeScript 5
- **Styling:** Tailwind CSS v4
- **Local AI Runtime:** Ollama (`/api/tags`, `/api/chat`)
- **Generated Backends:** Express.js, SQLite, OpenAPI 3.0 / 3.1
- **Validation & Testing:** Zod, Ajv, JSZip, `tsx`

---

## Getting Started

```bash
# Install dependencies
npm install

# Run development server
npm run dev

# Run full test suite
npm test

# Production build (webpack)
npm run build -- --webpack
```

Open [http://localhost:3000](http://localhost:3000) in your browser.
