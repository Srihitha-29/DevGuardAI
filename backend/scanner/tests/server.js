const express = require("express");
const { exec } = require("child_process");
const db = require("./db");
const app = express();

const jwtSecret = "supersecretjwtvalue";
const config = { apiKey: "AIzaSyFAKEKEY1234567890abcdefghijk", timeout: 5000 };
const defaultPassword = "welcome1";

app.get("/search", (req, res) => {
  const term = req.query.term;
  db.query(`SELECT * FROM products WHERE name LIKE '%${term}%'`, (err, rows) => res.json(rows));
});

app.get("/safe", (req, res) => {
  db.query("SELECT * FROM products WHERE id = ?", [req.query.id], (err, rows) => res.json(rows));
});

app.get("/run", (req, res) => {
  exec("nslookup " + req.query.host, (err, out) => res.send(out));
});

app.post("/calc", (req, res) => {
  res.send(String(eval(req.body.expr)));
});

fetch("http://api.analytics-example.com/track");
fetch("http://localhost:3000/health");
