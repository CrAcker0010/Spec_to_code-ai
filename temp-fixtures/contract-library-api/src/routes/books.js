"use strict";

const express = require("express");
const { randomUUID } = require("crypto");

const router = express.Router();

// In-memory store. Data resets when the server restarts.
let store = [
  {
    id: "1",
    title: "sample_title",
    author: "sample_author",
    isbn: "sample_isbn",
    available: false
  },
];

// GET /books — list all
router.get("/", (req, res) => {
  res.json(store);
});

// POST /books — create
router.post("/", (req, res) => {
  const body = req.body;
  const errors = [];
  if (body.title === undefined || body.title === null) errors.push("'title' is required.");
  if (body.title !== undefined && typeof body.title !== "string") errors.push("'title' must be a string.");
  if (body.author === undefined || body.author === null) errors.push("'author' is required.");
  if (body.author !== undefined && typeof body.author !== "string") errors.push("'author' must be a string.");
  if (body.isbn === undefined || body.isbn === null) errors.push("'isbn' is required.");
  if (body.isbn !== undefined && typeof body.isbn !== "string") errors.push("'isbn' must be a string.");
  if (body.available === undefined || body.available === null) errors.push("'available' is required.");
  if (body.available !== undefined && typeof body.available !== "boolean") errors.push("'available' must be a boolean.");
  if (errors.length > 0) return res.status(400).json({ error: errors.join(" ") });
  const item = {
      id: randomUUID(),
      title: body.title,
      author: body.author,
      isbn: body.isbn,
      available: body.available,
  };
  store.push(item);
  res.status(201).json(item);
});

// GET /books/:id — get by id
router.get("/:id", (req, res) => {
  const item = store.find((i) => i.id === req.params.id);
  if (!item) return res.status(404).json({ error: "Book not found." });
  res.json(item);
});

// PUT /books/:id — update
router.put("/:id", (req, res) => {
  const idx = store.findIndex((i) => i.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "Book not found." });
  const body = req.body;
  const errors = [];
  if (body.title === undefined || body.title === null) errors.push("'title' is required.");
  if (body.title !== undefined && typeof body.title !== "string") errors.push("'title' must be a string.");
  if (body.author === undefined || body.author === null) errors.push("'author' is required.");
  if (body.author !== undefined && typeof body.author !== "string") errors.push("'author' must be a string.");
  if (body.isbn === undefined || body.isbn === null) errors.push("'isbn' is required.");
  if (body.isbn !== undefined && typeof body.isbn !== "string") errors.push("'isbn' must be a string.");
  if (body.available === undefined || body.available === null) errors.push("'available' is required.");
  if (body.available !== undefined && typeof body.available !== "boolean") errors.push("'available' must be a boolean.");
  if (errors.length > 0) return res.status(400).json({ error: errors.join(" ") });
  store[idx] = {
      ...store[idx],
      title: body.title,
      author: body.author,
      isbn: body.isbn,
      available: body.available,
  };
  res.json(store[idx]);
});

// DELETE /books/:id — delete
router.delete("/:id", (req, res) => {
  const idx = store.findIndex((i) => i.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "Book not found." });
  store.splice(idx, 1);
  res.status(204).send();
});

module.exports = router;