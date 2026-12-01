const express = require("express");
const escapeHtml = require("escape-html");

const app = express();

function handler01(req, res) {
  const name = req.query.name;
  res.send("<h1>Hello " + name + "</h1>");
}

function handler02(req, res) {
  const query = req.query.q;
  res.send(`<div>Results for ${query}</div>`);
}

function handler03(req, res) {
  const name = req.query.name;
  res.send("<h1>Hello " + escapeHtml(name) + "</h1>");
}

function handler04(req, res) {
  const name = req.query.name;
  res.json({ greeting: "Hello", name });
}

function handler05(req, res) {
  const name = req.query.name;
  res.type("text/plain").send("Hello " + name);
}

function handler06(req, res) {
  const page = parseInt(req.query.page, 10);
  res.send("<p>Page " + page + "</p>");
}

app.get("/greet/a", handler01);
app.get("/greet/b", handler02);
app.get("/greet/c", handler03);
app.get("/greet/d", handler04);
app.get("/greet/e", handler05);
app.get("/greet/f", handler06);

module.exports = app;
