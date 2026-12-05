/**
 * API Forge — Phase 3B Test Fixtures & Preset OpenAPI Specifications
 *
 * Provides THREE distinct, controlled API fixtures and a broken negative specification:
 * 1. Fixture A: Library Management API (OpenAPI 3.1 CRUD, books)
 * 2. Fixture B: User Management API (OpenAPI 3.0 YAML, bearer auth, roles, users)
 * 3. Fixture C: E-Commerce API (OpenAPI 3.1, products, orders, nested arrays, enums, numeric bounds)
 * 4. Broken Negative Specification: for demonstrating contract violation detection
 */

export const FIXTURE_A_LIBRARY_SPEC = JSON.stringify(
  {
    openapi: "3.1.0",
    info: {
      title: "Library Management API",
      version: "1.0.0",
      description: "REST API for cataloging and managing library books",
    },
    paths: {
      "/health": {
        get: {
          summary: "Health Check",
          operationId: "getHealth",
          responses: {
            "200": {
              description: "API is healthy",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      status: { type: "string" },
                      api: { type: "string" },
                    },
                    required: ["status"],
                  },
                },
              },
            },
          },
        },
      },
      "/books": {
        get: {
          summary: "List all books",
          operationId: "listBooks",
          parameters: [
            {
              name: "limit",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1, maximum: 100 },
              description: "Maximum number of books to return",
            },
          ],
          responses: {
            "200": {
              description: "List of books",
              content: {
                "application/json": {
                  schema: {
                    type: "array",
                    items: { $ref: "#/components/schemas/Book" },
                  },
                },
              },
            },
          },
        },
        post: {
          summary: "Create a book",
          operationId: "createBook",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/BookInput" },
              },
            },
          },
          responses: {
            "201": {
              description: "Created book record",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Book" },
                },
              },
            },
            "400": {
              description: "Validation error",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: { error: { type: "string" } },
                    required: ["error"],
                  },
                },
              },
            },
          },
        },
      },
      "/books/{id}": {
        get: {
          summary: "Get book by ID",
          operationId: "getBookById",
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string" },
              description: "Unique book identifier",
            },
          ],
          responses: {
            "200": {
              description: "Book details",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Book" },
                },
              },
            },
            "404": {
              description: "Book not found",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: { error: { type: "string" } },
                    required: ["error"],
                  },
                },
              },
            },
          },
        },
        put: {
          summary: "Update book by ID",
          operationId: "updateBookById",
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string" },
            },
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/BookInput" },
              },
            },
          },
          responses: {
            "200": {
              description: "Updated book record",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Book" },
                },
              },
            },
            "400": {
              description: "Validation error",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: { error: { type: "string" } },
                    required: ["error"],
                  },
                },
              },
            },
          },
        },
        delete: {
          summary: "Delete book by ID",
          operationId: "deleteBookById",
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string" },
            },
          ],
          responses: {
            "204": {
              description: "Book successfully deleted",
            },
            "404": {
              description: "Book not found",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: { error: { type: "string" } },
                    required: ["error"],
                  },
                },
              },
            },
          },
        },
      },
    },
    components: {
      schemas: {
        Book: {
          type: "object",
          properties: {
            id: { type: "string" },
            title: { type: "string" },
            author: { type: "string" },
            publication_year: { type: "integer" },
            price: { type: "number" },
            available: { type: "boolean" },
          },
          required: ["id", "title", "author", "price", "available"],
        },
        BookInput: {
          type: "object",
          properties: {
            title: { type: "string" },
            author: { type: "string" },
            publication_year: { type: "integer" },
            price: { type: "number" },
            available: { type: "boolean" },
          },
          required: ["title", "author"],
        },
      },
    },
  },
  null,
  2
);

export const FIXTURE_B_USER_MANAGEMENT_SPEC = `
openapi: "3.0.3"
info:
  title: "User Management API"
  version: "2.1.0"
  description: "Identity and role management API with Bearer token authentication"
security:
  - BearerAuth: []
paths:
  /users:
    get:
      summary: "List all users"
      operationId: "listUsers"
      tags: ["Users"]
      parameters:
        - name: "role"
          in: "query"
          required: false
          schema:
            type: "string"
            enum: ["admin", "member", "guest"]
          description: "Filter users by assigned role"
        - name: "limit"
          in: "query"
          required: false
          schema:
            type: "integer"
            minimum: 1
            maximum: 50
      responses:
        "200":
          description: "List of user accounts"
          content:
            application/json:
              schema:
                type: "array"
                items:
                  $ref: "#/components/schemas/User"
        "401":
          description: "Missing or invalid authentication token"
    post:
      summary: "Create a user account"
      operationId: "createUser"
      tags: ["Users"]
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/CreateUserInput"
      responses:
        "201":
          description: "User account created successfully"
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/User"
        "400":
          description: "Validation error"
        "401":
          description: "Unauthorized"
  /users/{id}:
    get:
      summary: "Retrieve user profile by ID"
      operationId: "getUserById"
      tags: ["Users"]
      parameters:
        - name: "id"
          in: "path"
          required: true
          schema:
            type: "string"
          description: "User ID"
      responses:
        "200":
          description: "User account details"
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/User"
        "401":
          description: "Unauthorized"
        "404":
          description: "User not found"
    put:
      summary: "Update user profile"
      operationId: "updateUser"
      tags: ["Users"]
      parameters:
        - name: "id"
          in: "path"
          required: true
          schema:
            type: "string"
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/UpdateUserInput"
      responses:
        "200":
          description: "User profile updated"
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/User"
        "400":
          description: "Validation error"
        "401":
          description: "Unauthorized"
        "403":
          description: "Forbidden — insufficient permissions"
components:
  securitySchemes:
    BearerAuth:
      type: "http"
      scheme: "bearer"
      bearerFormat: "JWT"
      description: "Enter your Bearer JWT token"
  schemas:
    User:
      type: "object"
      properties:
        id:
          type: "string"
        username:
          type: "string"
        email:
          type: "string"
          format: "email"
        role:
          type: "string"
          enum: ["admin", "member", "guest"]
        is_active:
          type: "boolean"
        created_at:
          type: "string"
          format: "date-time"
      required: ["id", "username", "email", "role"]
    CreateUserInput:
      type: "object"
      properties:
        username:
          type: "string"
          minLength: 3
          maxLength: 30
        email:
          type: "string"
          format: "email"
        role:
          type: "string"
          enum: ["admin", "member", "guest"]
        password:
          type: "string"
          minLength: 8
      required: ["username", "email", "password"]
    UpdateUserInput:
      type: "object"
      properties:
        username:
          type: "string"
        email:
          type: "string"
          format: "email"
        role:
          type: "string"
          enum: ["admin", "member", "guest"]
`;

export const FIXTURE_C_ECOMMERCE_SPEC = JSON.stringify(
  {
    openapi: "3.1.0",
    info: {
      title: "E-Commerce Orders & Catalog API",
      version: "3.0.1",
      description: "High-volume retail API with nested line items, enums, and numeric bounds",
    },
    paths: {
      "/products": {
        get: {
          summary: "List catalog products",
          operationId: "listProducts",
          parameters: [
            {
              name: "category",
              in: "query",
              required: false,
              schema: {
                type: "string",
                enum: ["electronics", "apparel", "home", "books"],
              },
            },
            {
              name: "min_price",
              in: "query",
              required: false,
              schema: { type: "number", minimum: 0 },
            },
          ],
          responses: {
            "200": {
              description: "Catalog products",
              content: {
                "application/json": {
                  schema: {
                    type: "array",
                    items: { $ref: "#/components/schemas/Product" },
                  },
                },
              },
            },
          },
        },
      },
      "/products/{id}": {
        get: {
          summary: "Get product by ID",
          operationId: "getProductById",
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "integer", minimum: 1 },
              description: "Numeric product ID",
            },
          ],
          responses: {
            "200": {
              description: "Product details",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Product" },
                },
              },
            },
            "404": {
              description: "Product not found",
            },
          },
        },
      },
      "/orders": {
        post: {
          summary: "Create a customer order",
          operationId: "createOrder",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/CreateOrderInput" },
              },
            },
          },
          responses: {
            "201": {
              description: "Order placed successfully",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Order" },
                },
              },
            },
            "400": {
              description: "Validation failure",
            },
          },
        },
      },
      "/orders/{orderId}": {
        get: {
          summary: "Get order details",
          operationId: "getOrderById",
          parameters: [
            {
              name: "orderId",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": {
              description: "Order details",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Order" },
                },
              },
            },
            "404": {
              description: "Order not found",
            },
          },
        },
      },
    },
    components: {
      schemas: {
        Product: {
          type: "object",
          properties: {
            id: { type: "integer" },
            name: { type: "string" },
            category: {
              type: "string",
              enum: ["electronics", "apparel", "home", "books"],
            },
            price: { type: "number", minimum: 0.01 },
            stock_quantity: { type: "integer", minimum: 0 },
          },
          required: ["id", "name", "category", "price", "stock_quantity"],
        },
        OrderItemInput: {
          type: "object",
          properties: {
            product_id: { type: "integer", minimum: 1 },
            quantity: { type: "integer", minimum: 1, maximum: 99 },
            unit_price: { type: "number", minimum: 0.01 },
          },
          required: ["product_id", "quantity", "unit_price"],
        },
        CreateOrderInput: {
          type: "object",
          properties: {
            customer_email: { type: "string", format: "email" },
            shipping_address: {
              type: "object",
              properties: {
                street: { type: "string" },
                city: { type: "string" },
                postal_code: { type: "string" },
                country: { type: "string" },
              },
              required: ["street", "city", "country"],
            },
            items: {
              type: "array",
              items: { $ref: "#/components/schemas/OrderItemInput" },
              minItems: 1,
            },
          },
          required: ["customer_email", "shipping_address", "items"],
        },
        Order: {
          type: "object",
          properties: {
            id: { type: "string", format: "uuid" },
            customer_email: { type: "string", format: "email" },
            status: {
              type: "string",
              enum: ["pending", "processing", "shipped", "delivered", "cancelled"],
            },
            total_amount: { type: "number", minimum: 0 },
            items: {
              type: "array",
              items: { $ref: "#/components/schemas/OrderItemInput" },
            },
            created_at: { type: "string", format: "date-time" },
          },
          required: ["id", "customer_email", "status", "total_amount", "items"],
        },
      },
    },
  },
  null,
  2
);

export const BROKEN_CONTRACT_SPEC = JSON.stringify(
  {
    openapi: "3.1.0",
    info: {
      title: "Broken Negative Contract API",
      version: "1.0.0",
      description: "Spec with deliberately contradictory schemas to verify negative detection",
    },
    paths: {
      "/books": {
        get: {
          summary: "Broken expectations for list",
          operationId: "brokenList",
          responses: {
            "200": {
              description: "Expects single object instead of array",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      mandatoryNonexistentField: { type: "string" },
                    },
                    required: ["mandatoryNonexistentField"],
                    additionalProperties: false,
                  },
                },
              },
            },
          },
        },
      },
    },
  },
  null,
  2
);
