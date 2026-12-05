/**
 * API Forge — Reusable Test Presets
 *
 * Provides pre-configured test suites:
 * 1. Library Management API Suite (10 functional, contract, and validation cases)
 * 2. Deliberate Failure & Security Suite (demonstrating truthful FAIL and SSRF ERROR reporting)
 */

import type { TestCase } from "./types";

export const LIBRARY_API_PRESET: TestCase[] = [
  {
    id: "lib-01",
    name: "1. Health Check Endpoint",
    description: "Verifies the service is operational and reporting healthy status",
    method: "GET",
    endpoint: "/health",
    expectedStatus: 200,
    assertions: [
      {
        type: "jsonField",
        field: "status",
        operator: "equals",
        expected: "ok",
        description: "Status must be 'ok'",
      },
      {
        type: "responseTime",
        operator: "lessThan",
        expected: 1500,
        description: "Response time must be under 1500ms",
      },
    ],
    timeoutMs: 5000,
    isDestructive: false,
  },
  {
    id: "lib-02",
    name: "2. List Books Collection",
    description: "Fetches collection of books and validates array structure",
    method: "GET",
    endpoint: "/books",
    expectedStatus: 200,
    assertions: [
      {
        type: "jsonBody",
        operator: "type",
        expected: "array",
        description: "Response body must be an array",
      },
    ],
    timeoutMs: 5000,
    isDestructive: false,
  },
  {
    id: "lib-03",
    name: "3. Create New Book",
    description: "Creates a new book record with required metadata and stores assigned ID",
    method: "POST",
    endpoint: "/books",
    headers: {
      "Content-Type": "application/json",
    },
    body: {
      title: "Clean Architecture",
      author: "Robert C. Martin",
      isbn: "978-0134494166",
      available: true,
    },
    expectedStatus: 201,
    assertions: [
      {
        type: "jsonField",
        field: "id",
        operator: "exists",
        description: "Generated book must have an 'id'",
      },
      {
        type: "jsonField",
        field: "title",
        operator: "equals",
        expected: "Clean Architecture",
        description: "Title must match submitted data",
      },
      {
        type: "jsonField",
        field: "available",
        operator: "equals",
        expected: true,
        description: "Availability status must be true",
      },
    ],
    timeoutMs: 5000,
    isDestructive: false,
  },
  {
    id: "lib-04",
    name: "4. Get Book by ID",
    description: "Retrieves the previously created book using dynamic {{id}}",
    method: "GET",
    endpoint: "/books/{{id}}",
    expectedStatus: 200,
    assertions: [
      {
        type: "jsonField",
        field: "id",
        operator: "equals",
        expected: "{{id}}",
        description: "Returned ID must match requested book ID",
      },
      {
        type: "jsonField",
        field: "author",
        operator: "equals",
        expected: "Robert C. Martin",
        description: "Author must be 'Robert C. Martin'",
      },
    ],
    timeoutMs: 5000,
    isDestructive: false,
  },
  {
    id: "lib-05",
    name: "5. Update Book by ID",
    description: "Updates an existing book record",
    method: "PUT",
    endpoint: "/books/{{id}}",
    headers: {
      "Content-Type": "application/json",
    },
    body: {
      title: "Clean Architecture (Second Edition)",
      author: "Robert C. Martin",
      isbn: "978-0134494166",
      available: false,
    },
    expectedStatus: 200,
    assertions: [
      {
        type: "jsonField",
        field: "title",
        operator: "equals",
        expected: "Clean Architecture (Second Edition)",
        description: "Title must reflect updated value",
      },
      {
        type: "jsonField",
        field: "available",
        operator: "equals",
        expected: false,
        description: "Availability must be updated to false",
      },
    ],
    timeoutMs: 5000,
    isDestructive: false,
  },
  {
    id: "lib-06",
    name: "6. Delete Book by ID",
    description: "Deletes the book record (requires destructive confirmation)",
    method: "DELETE",
    endpoint: "/books/{{id}}",
    expectedStatus: 204,
    assertions: [],
    timeoutMs: 5000,
    isDestructive: true,
    confirmedDestructive: true,
  },
  {
    id: "lib-07",
    name: "7. Verify Deleted Book Returns 404",
    description: "Ensures the deleted record is no longer accessible",
    method: "GET",
    endpoint: "/books/{{id}}",
    expectedStatus: 404,
    assertions: [
      {
        type: "jsonField",
        field: "error",
        operator: "exists",
        description: "Error message must be present for 404",
      },
    ],
    timeoutMs: 5000,
    isDestructive: false,
  },
  {
    id: "lib-08",
    name: "8. Negative: Invalid Field Type",
    description: "Sends incorrect data type (boolean where string expected) to test validation",
    method: "POST",
    endpoint: "/books",
    headers: {
      "Content-Type": "application/json",
    },
    body: {
      title: 12345, // invalid type: number instead of string
      author: "Valid Author",
      isbn: "123",
      available: "not-a-boolean", // invalid type: string instead of boolean
    },
    expectedStatus: 400,
    assertions: [
      {
        type: "jsonField",
        field: "error",
        operator: "contains",
        expected: "must be",
        description: "Error response must describe type mismatch",
      },
    ],
    timeoutMs: 5000,
    isDestructive: false,
  },
  {
    id: "lib-09",
    name: "9. Negative: Missing Required Field",
    description: "Omits required fields to test validation rejection",
    method: "POST",
    endpoint: "/books",
    headers: {
      "Content-Type": "application/json",
    },
    body: {
      // title and author are missing
      isbn: "978-0000000000",
    },
    expectedStatus: 400,
    assertions: [
      {
        type: "jsonField",
        field: "error",
        operator: "contains",
        expected: "required",
        description: "Error response must indicate required field is missing",
      },
    ],
    timeoutMs: 5000,
    isDestructive: false,
  },
  {
    id: "lib-10",
    name: "10. Negative: Nonexistent Record ID",
    description: "Requests an unknown ID to ensure proper 404 handling",
    method: "GET",
    endpoint: "/books/nonexistent-id-999999",
    expectedStatus: 404,
    assertions: [
      {
        type: "jsonField",
        field: "error",
        operator: "exists",
        description: "Error response must indicate resource was not found",
      },
    ],
    timeoutMs: 5000,
    isDestructive: false,
  },
];

export const TRUTHFUL_FAILURE_PRESET: TestCase[] = [
  {
    id: "fail-01",
    name: "Deliberate Status Failure (Expect 200 on 404)",
    description: "Tests a missing path expecting 200. Must produce truthful FAIL.",
    method: "GET",
    endpoint: "/books/deliberately-missing-path",
    expectedStatus: 200, // Deliberate mismatch
    assertions: [],
    timeoutMs: 5000,
    isDestructive: false,
  },
  {
    id: "fail-02",
    name: "Deliberate Assertion Failure (Impossible Field Value)",
    description: "Tests /health but expects status to be 'definitely-broken-status'",
    method: "GET",
    endpoint: "/health",
    expectedStatus: 200,
    assertions: [
      {
        type: "jsonField",
        field: "status",
        operator: "equals",
        expected: "definitely-broken-status",
        description: "Should fail because status is 'ok'",
      },
    ],
    timeoutMs: 5000,
    isDestructive: false,
  },
  {
    id: "fail-03",
    name: "Security: SSRF Cloud Metadata Block",
    description: "Attempts outbound call to 169.254.169.254. Must produce ERROR.",
    method: "GET",
    endpoint: "http://169.254.169.254/latest/meta-data/",
    expectedStatus: 200,
    assertions: [],
    timeoutMs: 3000,
    isDestructive: false,
  },
];
