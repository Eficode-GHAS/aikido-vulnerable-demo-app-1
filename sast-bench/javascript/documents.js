const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();

const DOCS_DIR = "/srv/app/documents";

function handler01(req, res) {
  const name = req.query.name;
  res.sendFile(path.join(DOCS_DIR, name));
}

function handler02(req, res) {
  const name = req.query.name;
  fs.readFile(DOCS_DIR + "/" + name, "utf8", (err, data) => res.send(data));
}

function handler03(req, res) {
  const name = String(req.query.name);
  res.sendFile(name, { root: DOCS_DIR });
}

function handler04(req, res) {
  const name = path.basename(String(req.query.name));
  fs.readFile(path.join(DOCS_DIR, name), "utf8", (err, data) => res.send(data));
}

function handler05(req, res) {
  const fullPath = path.resolve(DOCS_DIR, String(req.query.name));
  if (!fullPath.startsWith(DOCS_DIR + path.sep)) {
    return res.sendStatus(403);
  }
  fs.readFile(fullPath, "utf8", (err, data) => res.send(data));
}

function handler06(req, res) {
  const name = req.query.name;
  if (!["terms.txt", "privacy.txt", "imprint.txt"].includes(name)) {
    return res.sendStatus(404);
  }
  fs.readFile(path.join(DOCS_DIR, name), "utf8", (err, data) => res.send(data));
}

app.get("/docs/a", handler01);
app.get("/docs/b", handler02);
app.get("/docs/c", handler03);
app.get("/docs/d", handler04);
app.get("/docs/e", handler05);
app.get("/docs/f", handler06);

module.exports = app;
