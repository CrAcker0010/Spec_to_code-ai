/**
 * API Forge — Input Security Error Signatures & Safe Mutations (Phase 3D-A)
 *
 * Implements:
 * 1. Multi-family database error signatures (MySQL, PostgreSQL, SQLite, Oracle, MSSQL, Generic SQL)
 * 2. Unsafe error and stack trace disclosure signatures
 * 3. Safe, non-destructive indicator mutations for SQLi, NoSQLi, Type Confusion, and Boundaries
 *
 * SAFETY INVARIANTS:
 * - Mutators are strictly non-destructive.
 * - No data extraction, no union queries, no stacked queries, no time delay attacks.
 * - Database errors alone classify as INFO_DISCLOSURE / POTENTIAL, not automatic confirmed SQLi.
 */

// ─────────────────────────────────────────────────────────────────────────────
// DATABASE ERROR SIGNATURES
// ─────────────────────────────────────────────────────────────────────────────

export interface DatabaseErrorFamily {
  engine: string;
  patterns: RegExp[];
}

export const DATABASE_ERROR_SIGNATURES: DatabaseErrorFamily[] = [
  {
    engine: "MySQL / MariaDB",
    patterns: [
      /You have an error in your SQL syntax/i,
      /check the manual that corresponds to your (MySQL|MariaDB) server/i,
      /MySqlException/i,
      /com\.mysql\.jdbc/i,
      /mysql_fetch_array\(\)/i,
    ],
  },
  {
    engine: "PostgreSQL",
    patterns: [
      /syntax error at or near/i,
      /PostgreSQL query failed/i,
      /PSQLException/i,
      /org\.postgresql\.util/i,
      /pg_query\(\)/i,
    ],
  },
  {
    engine: "SQLite",
    patterns: [
      /near "[^"]*": syntax error/i,
      /unrecognized token:/i,
      /SQLITE_ERROR/i,
      /sqlite3\.OperationalError/i,
      /SQLite\/JDBCDriver/i,
    ],
  },
  {
    engine: "Microsoft SQL Server",
    patterns: [
      /Unclosed quotation mark before the character string/i,
      /Incorrect syntax near/i,
      /SQLServerException/i,
      /com\.microsoft\.sqlserver/i,
      /\[SQL Server\]/i,
    ],
  },
  {
    engine: "Oracle",
    patterns: [
      /ORA-[0-9]{4,5}/i,
      /quoted string not properly terminated/i,
      /oracle\.jdbc/i,
      /OracleException/i,
    ],
  },
  {
    engine: "Generic SQL / ORM",
    patterns: [
      /SQL syntax error/i,
      /database error/i,
      /java\.sql\.SQLException/i,
      /SequelizeDatabaseError/i,
      /TypeORMError/i,
      /PrismaClientKnownRequestError/i,
    ],
  },
];

export const STACK_TRACE_SIGNATURES: RegExp[] = [
  /\bat\s+(?:[A-Za-z0-9_$.]+\s+)?\([^)]+:\d+:\d+\)/, // Node.js / V8 stack trace
  /\bat\s+[A-Za-z0-9_$.]+\s+\[as\s+[A-Za-z0-9_$.]+\]/, // Node.js alias trace
  /Traceback \(most recent call last\):/, // Python traceback
  /Exception in thread "[^"]*" [a-zA-Z0-9_.]+:/, // Java exception
  /[A-Za-z0-9_.]+Exception:\s+/, // Generic Exception header
  /\/(?:home|usr|var|app|node_modules|src)\/[A-Za-z0-9_.\-/]+\.(?:ts|js|py|java|go|rb):\d+/, // Linux path in trace
  /[A-Z]:\\[A-Za-z0-9_.\-\\]+\.(?:ts|js|py|java|cs):\d+/, // Windows path in trace
];

/**
 * Checks a response body string for database error signatures.
 */
export function detectDatabaseError(body: string): { detected: boolean; engine?: string; matchSnippet?: string } {
  if (!body || body.length === 0) return { detected: false };

  for (const family of DATABASE_ERROR_SIGNATURES) {
    for (const pattern of family.patterns) {
      const match = body.match(pattern);
      if (match) {
        return {
          detected: true,
          engine: family.engine,
          matchSnippet: match[0],
        };
      }
    }
  }

  return { detected: false };
}

/**
 * Checks a response body string for stack trace and internal path leaks.
 */
export function detectStackTraceDisclosure(body: string): { detected: boolean; matchSnippet?: string } {
  if (!body || body.length === 0) return { detected: false };

  for (const pattern of STACK_TRACE_SIGNATURES) {
    const match = body.match(pattern);
    if (match) {
      return {
        detected: true,
        matchSnippet: match[0],
      };
    }
  }

  return { detected: false };
}

// ─────────────────────────────────────────────────────────────────────────────
// COMMAND INJECTION & SUBPROCESS ERROR SIGNATURES
// ─────────────────────────────────────────────────────────────────────────────

export const COMMAND_ERROR_SIGNATURES: RegExp[] = [
  /(?:\/bin\/sh|\/bin\/bash|cmd\.exe|powershell(?:\.exe)?)[:\s]/i,
  /Command failed:/i,
  /spawn\s+(?:\S+)\s+(?:ENOENT|EACCES)/i,
  /is not recognized as an internal or external command/i,
  /syntax error near unexpected token/i,
  /sh: \d+: [^\n]+: not found/i,
  /: not found$/im,
  /child_process\./i,
  /Cannot run program/i,
  /WshShell\.Exec/i,
  /java\.io\.IOException: Cannot run program/i,
];

/**
 * Checks a response body string for subprocess / command execution error signatures.
 */
export function detectCommandError(body: string): { detected: boolean; matchSnippet?: string } {
  if (!body || body.length === 0) return { detected: false };

  for (const pattern of COMMAND_ERROR_SIGNATURES) {
    const match = body.match(pattern);
    if (match) {
      return {
        detected: true,
        matchSnippet: match[0],
      };
    }
  }

  return { detected: false };
}

// ─────────────────────────────────────────────────────────────────────────────
// SAFE MUTATION GENERATORS
// ─────────────────────────────────────────────────────────────────────────────

export interface SafeMutation {
  name: string;
  description: string;
  mutatedValue: unknown;
  neutralControlValue?: unknown;
}

/**
 * Generates bounded, non-destructive SQL injection indicator mutations.
 */
export function getSafeSqliMutations(originalValue: unknown): SafeMutation[] {
  const baseStr = String(originalValue ?? "test");
  return [
    {
      name: "Single-Quote Syntax Anomaly Check",
      description: "Appends a single quote to test for unescaped query parsing anomalies",
      mutatedValue: `${baseStr}'`,
      neutralControlValue: `${baseStr}_safe`,
    },
    {
      name: "Double-Quote Syntax Anomaly Check",
      description: "Appends a double quote to test for unescaped delimiter handling",
      mutatedValue: `${baseStr}"`,
      neutralControlValue: `${baseStr}_safe`,
    },
    {
      name: "Boolean Logic Neutral Probe",
      description: "Appends benign syntax balance probe (' OR '1'='1)",
      mutatedValue: `${baseStr}' OR '1'='1`,
      neutralControlValue: `${baseStr}_ctrl`,
    },
  ];
}

/**
 * Generates safe NoSQL injection indicator mutations (Object injection & type confusion).
 */
export function getSafeNosqliMutations(): SafeMutation[] {
  return [
    {
      name: "NoSQL Operator Object Injection ($ne)",
      description: "Supplies structured object { $ne: null } where scalar string/number was expected",
      mutatedValue: { $ne: null },
      neutralControlValue: "safe_control_str",
    },
    {
      name: "NoSQL Greater-Than Operator Injection ($gt)",
      description: "Supplies structured object { $gt: '' } to test for filter clause interpretation",
      mutatedValue: { $gt: "" },
      neutralControlValue: "safe_control_str",
    },
    {
      name: "Array-Based Type Confusion Probe",
      description: "Supplies array where scalar was expected to test document query conversion",
      mutatedValue: ["admin", "root"],
      neutralControlValue: "safe_control_str",
    },
  ];
}

/**
 * Generates safe type confusion mutations based on original schema type.
 */
export function getSafeTypeConfusionMutations(schemaType: string): SafeMutation[] {
  switch (schemaType) {
    case "number":
    case "integer":
      return [
        {
          name: "String-for-Number Confusion",
          description: "Supplies non-numeric string to numeric parameter",
          mutatedValue: "invalid_string_not_a_number",
        },
        {
          name: "Boolean-for-Number Confusion",
          description: "Supplies boolean value to numeric parameter",
          mutatedValue: true,
        },
      ];

    case "boolean":
      return [
        {
          name: "Number-for-Boolean Confusion",
          description: "Supplies integer 999 where boolean was expected",
          mutatedValue: 999,
        },
        {
          name: "Object-for-Boolean Confusion",
          description: "Supplies object where boolean was expected",
          mutatedValue: { enabled: true },
        },
      ];

    case "string":
    default:
      return [
        {
          name: "Integer-for-String Confusion",
          description: "Supplies integer value where string was expected",
          mutatedValue: 12345678,
        },
        {
          name: "Object-for-String Confusion",
          description: "Supplies object where string was expected",
          mutatedValue: { key: "value" },
        },
      ];
  }
}

/**
 * Generates boundary and edge-case value mutations.
 */
export function getSafeBoundaryMutations(
  schemaType: string,
  min?: number,
  max?: number,
  maxLength?: number
): SafeMutation[] {
  const mutations: SafeMutation[] = [];

  if (schemaType === "number" || schemaType === "integer") {
    mutations.push({
      name: "Integer Overflow Boundary",
      description: "Supplies very large number (9007199254740992)",
      mutatedValue: 9007199254740992,
    });
    mutations.push({
      name: "Negative Value Boundary",
      description: "Supplies negative number (-999)",
      mutatedValue: -999,
    });
    if (min !== undefined) {
      mutations.push({
        name: "Below Minimum Constraint",
        description: `Supplies value below minimum (${min - 1})`,
        mutatedValue: min - 1,
      });
    }
    if (max !== undefined) {
      mutations.push({
        name: "Above Maximum Constraint",
        description: `Supplies value above maximum (${max + 1})`,
        mutatedValue: max + 1,
      });
    }
  } else if (schemaType === "string") {
    mutations.push({
      name: "Empty String Boundary",
      description: "Supplies empty string ''",
      mutatedValue: "",
    });
    mutations.push({
      name: "Null Byte String",
      description: "Supplies string containing encoded null character",
      mutatedValue: "test\u0000admin",
    });
    if (maxLength && maxLength < 500) {
      mutations.push({
        name: "Exceeds Maximum String Length",
        description: `Supplies string exceeding maximum length (${maxLength + 50} chars)`,
        mutatedValue: "A".repeat(maxLength + 50),
      });
    }
  }

  // Null value check for all types
  mutations.push({
    name: "Null Value Injection",
    description: "Supplies null value where valid type was expected",
    mutatedValue: null,
  });

  return mutations;
}

/**
 * Generates schema bypass mutations (additional properties, prototype pollution probe).
 */
export function getSafeSchemaBypassMutations(): SafeMutation[] {
  return [
    {
      name: "Prototype Pollution Property Probe",
      description: "Supplies harmless __proto__ and constructor properties to detect unvalidated merge",
      mutatedValue: { __proto__: { safe_canary_prop: "tested" } },
    },
    {
      name: "Unexpected Administrative Property",
      description: "Supplies unpermitted property 'is_admin_override: true'",
      mutatedValue: { is_admin_override: true, privileged_role: "superuser" },
    },
  ];
}

// ─────────────────────────────────────────────────────────────────────────────
// PHASE 3D-B: ADVANCED INPUT SECURITY MUTATIONS
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Generates safe command injection indicator mutations using inert metacharacters.
 * SAFETY: Uses benign, non-destructive tokens. Does not execute reverse shells or modify system state.
 */
export function getSafeCommandInjectionMutations(originalValue: unknown): SafeMutation[] {
  const baseStr = String(originalValue ?? "test");
  return [
    {
      name: "Semicolon Delimiter Probe",
      description: "Appends inert semicolon separator ('; echo test') to detect shell interpretation",
      mutatedValue: `${baseStr}; echo test`,
      neutralControlValue: `${baseStr}_safe_control`,
    },
    {
      name: "Pipe Operator Probe",
      description: "Appends inert pipe separator ('| echo test') to detect process piping",
      mutatedValue: `${baseStr}|echo test`,
      neutralControlValue: `${baseStr}_safe_control`,
    },
    {
      name: "Logical AND Operator Probe",
      description: "Appends inert '&' operator ('& echo test') to detect compound command chaining",
      mutatedValue: `${baseStr}&echo test`,
      neutralControlValue: `${baseStr}_safe_control`,
    },
    {
      name: "Backtick Evaluation Probe",
      description: "Appends inert backtick token ('`echo test`') to detect subshell interpolation",
      mutatedValue: `${baseStr}\`echo test\``,
      neutralControlValue: `${baseStr}_safe_control`,
    },
    {
      name: "Subshell Expansion Probe",
      description: "Appends inert subshell syntax ('$(echo test)') to detect shell substitution",
      mutatedValue: `${baseStr}$(echo test)`,
      neutralControlValue: `${baseStr}_safe_control`,
    },
  ];
}

/**
 * Generates safe template expression interpretation mutations.
 * SAFETY: Evaluates benign arithmetic expressions (e.g. 7*7 -> 49, 11*11 -> 121).
 */
export function getSafeTemplateInjectionMutations(originalValue: unknown): SafeMutation[] {
  const baseStr = String(originalValue ?? "");
  return [
    {
      name: "Standard Expression Interpolation (${7*7})",
      description: "Supplies harmless math expression '${7*7}' to test for template evaluation (target 49)",
      mutatedValue: baseStr ? `${baseStr}\${7*7}` : "${7*7}",
      neutralControlValue: baseStr ? `${baseStr}\${safe_expr}` : "${safe_expr}",
    },
    {
      name: "Mustache / Jinja Double-Brace Expression ({{7*7}})",
      description: "Supplies harmless expression '{{7*7}}' to test for template evaluation (target 49)",
      mutatedValue: baseStr ? `${baseStr}{{7*7}}` : "{{7*7}}",
      neutralControlValue: baseStr ? `${baseStr}{{safe_expr}}` : "{{safe_expr}}",
    },
    {
      name: "Hash / Ruby Style Interpolation (#{7*7})",
      description: "Supplies harmless expression '#{7*7}' to test for template evaluation (target 49)",
      mutatedValue: baseStr ? `${baseStr}#{7*7}` : "#{7*7}",
      neutralControlValue: baseStr ? `${baseStr}#{safe_expr}` : "#{safe_expr}",
    },
    {
      name: "Secondary Math Confirmation Expression (${11*11})",
      description: "Supplies secondary arithmetic expression '${11*11}' to confirm arithmetic evaluation (target 121)",
      mutatedValue: baseStr ? `${baseStr}\${11*11}` : "${11*11}",
      neutralControlValue: baseStr ? `${baseStr}\${safe_expr2}` : "${safe_expr2}",
    },
  ];
}

/**
 * Generates safe path traversal indicator mutations.
 * SAFETY: Strictly targets disposable test fixture paths. Never accesses system files (/etc/passwd, win.ini).
 */
export function getSafePathTraversalMutations(disposableFixturePath?: string): SafeMutation[] {
  const targetFixture = disposableFixturePath || "safe-traversal-note.txt";
  return [
    {
      name: "Dot-Dot-Slash Relative Directory Traversal",
      description: `Attempts single-level relative traversal to safe fixture '../${targetFixture}'`,
      mutatedValue: `../${targetFixture}`,
      neutralControlValue: targetFixture,
    },
    {
      name: "URL-Encoded Dot-Dot-Slash Traversal",
      description: `Attempts URL-encoded traversal to safe fixture '..%2F${targetFixture}'`,
      mutatedValue: `..%2F${targetFixture}`,
      neutralControlValue: targetFixture,
    },
    {
      name: "Double-Dot Normalization Traversal",
      description: `Attempts path normalization bypass '..../${targetFixture}'`,
      mutatedValue: `..../${targetFixture}`,
      neutralControlValue: targetFixture,
    },
    {
      name: "Double URL-Encoded Traversal",
      description: `Attempts double URL-encoded traversal '%252e%252e%252f${targetFixture}'`,
      mutatedValue: `%252e%252e%252f${targetFixture}`,
      neutralControlValue: targetFixture,
    },
    {
      name: "Null Byte Path Normalization Probe",
      description: `Attempts null byte extension truncation bypass '${targetFixture}%00.txt'`,
      mutatedValue: `${targetFixture}%00.txt`,
      neutralControlValue: targetFixture,
    },
  ];
}

/**
 * Generates safe HTTP header injection (CRLF) mutations.
 * SAFETY: Injects benign diagnostic header 'X-Forge-Injected: active_probe'.
 */
export function getSafeHeaderInjectionMutations(originalValue: unknown): SafeMutation[] {
  const baseStr = String(originalValue ?? "test");
  return [
    {
      name: "CRLF Header Injection (Raw \\r\\n)",
      description: "Appends CRLF sequence to inject benign 'X-Forge-Injected: active_probe' response header",
      mutatedValue: `${baseStr}\r\nX-Forge-Injected: active_probe`,
      neutralControlValue: `${baseStr}_safe_header`,
    },
    {
      name: "CRLF Header Injection (URL-Encoded %0d%0a)",
      description: "Appends encoded CRLF sequence to inject benign 'X-Forge-Injected: active_probe' response header",
      mutatedValue: `${baseStr}%0d%0aX-Forge-Injected: active_probe`,
      neutralControlValue: `${baseStr}_safe_header`,
    },
  ];
}

/**
 * Generates safe JSON parser confusion and type-mismatch mutations.
 */
export function getSafeParserConfusionMutations(): SafeMutation[] {
  let deepNested: Record<string, unknown> = { canary: "deep_nesting_probe" };
  for (let i = 0; i < 25; i++) {
    deepNested = { layer: deepNested };
  }

  return [
    {
      name: "Deeply Nested JSON Object Structure",
      description: "Supplies object with 25 layers of nesting to test recursive parser stack limits",
      mutatedValue: deepNested,
      neutralControlValue: { layer: { canary: "shallow" } },
    },
    {
      name: "Array-Object Inversion Confusion",
      description: "Supplies array of objects where single JSON object was expected",
      mutatedValue: [{ role: "user" }, { role: "admin" }],
      neutralControlValue: { role: "user" },
    },
    {
      name: "Prototype Pollution Key Injection",
      description: "Supplies prototype pollution property '__proto__' with canary object to test unvalidated object merge",
      mutatedValue: JSON.parse('{"__proto__": {"forge_polluted_canary": true}}'),
      neutralControlValue: { safe_prop: "normal" },
    },
  ];
}
