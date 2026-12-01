const express = require("express");
const axios = require("axios");

const app = express();

const ALLOWED_HOSTS = new Set(["api.example.com", "status.example.com"]);

const SERVICE_URLS = new Map([
  ["billing", "https://billing.internal.example.com/health"],
  ["search", "https://search.internal.example.com/health"],
]);

async function handler01(req, res) {
  const response = await axios.get(req.query.url);
  res.send(response.data);
}

async function handler02(req, res) {
  const host = req.query.host;
  const response = await axios.get(`http://${host}/status`);
  res.send(response.data);
}

async function handler03(req, res) {
  let parsed;
  try {
    parsed = new URL(String(req.query.url));
  } catch {
    return res.sendStatus(400);
  }
  if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname)) {
    return res.sendStatus(400);
  }
  const response = await axios.get(parsed.href);
  res.send(response.data);
}

async function handler04(req, res) {
  const itemId = parseInt(req.query.id, 10);
  const response = await axios.get(`https://api.example.com/items/${itemId}`);
  res.send(response.data);
}

async function handler05(req, res) {
  const response = await axios.get("https://api.example.com/search", { params: { q: req.query.q } });
  res.send(response.data);
}

async function handler06(req, res) {
  const url = SERVICE_URLS.get(req.query.service);
  if (url === undefined) {
    return res.sendStatus(404);
  }
  const response = await axios.get(url);
  res.send(response.data);
}

app.get("/proxy/a", handler01);
app.get("/proxy/b", handler02);
app.get("/proxy/c", handler03);
app.get("/proxy/d", handler04);
app.get("/proxy/e", handler05);
app.get("/proxy/f", handler06);

module.exports = app;
