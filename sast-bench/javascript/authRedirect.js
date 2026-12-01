const express = require("express");

const app = express();

const TRUSTED_REDIRECT_HOSTS = new Set(["example.com", "www.example.com"]);

const LANDING_PAGES = new Map([
  ["home", "/"],
  ["settings", "/settings"],
  ["billing", "/billing"],
]);

function handler01(req, res) {
  res.redirect(req.query.next);
}

function handler02(req, res) {
  const domain = req.query.domain;
  res.redirect("https://" + domain + "/welcome");
}

function handler03(req, res) {
  let target = req.query.next;
  if (
    typeof target !== "string" ||
    !target.startsWith("/") ||
    target.startsWith("//") ||
    /[\\\t\r\n]/.test(target)
  ) {
    target = "/";
  }
  res.redirect(target);
}

function handler04(req, res) {
  const tab = String(req.query.tab || "overview");
  res.redirect("/profile?tab=" + encodeURIComponent(tab));
}

function handler05(req, res) {
  res.redirect(LANDING_PAGES.get(req.query.page) || "/");
}

function handler06(req, res) {
  let target = "https://example.com/";
  try {
    const parsed = new URL(String(req.query.next));
    if (parsed.protocol === "https:" && TRUSTED_REDIRECT_HOSTS.has(parsed.hostname)) {
      target = parsed.href;
    }
  } catch {
    target = "https://example.com/";
  }
  res.redirect(target);
}

app.get("/login/a", handler01);
app.get("/login/b", handler02);
app.get("/login/c", handler03);
app.get("/login/d", handler04);
app.get("/login/e", handler05);
app.get("/login/f", handler06);

module.exports = app;
