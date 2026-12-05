"use strict";

const express = require("express");
const cors = require("cors");

const booksRouter = require("./routes/books");

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(cors());
app.use(express.json());

// Health check
app.get("/health", (req, res) => {
  res.json({ status: "ok", api: "Library Management API" });
});

// Routes
app.use("/books", booksRouter);

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: "Route not found." });
});

// Error handler
app.use((err, req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error." });
});

app.listen(PORT, () => {
  console.log(`Library Management API running on http://localhost:${PORT}`);
  console.log("Available routes:");
  console.log("  http://localhost:" + PORT + "/books");
});
