const express = require("express");
const { exec, execFile, execSync } = require("child_process");

const app = express();

const MAINTENANCE_COMMANDS = new Map([
  ["disk", "df -h"],
  ["uptime", "uptime"],
  ["memory", "free -m"],
]);

const SHELL_DIAGNOSTICS_ENABLED = false;

function handler01(req, res) {
  const host = req.query.host;
  exec("ping -c 1 " + host, (err, stdout) => res.send(stdout));
}

function handler02(req, res) {
  const host = req.query.host;
  const output = execSync(`nslookup ${host}`);
  res.send(output.toString());
}

function handler03(req, res) {
  const host = String(req.query.host);
  execFile("ping", ["-c", "1", "--", host], (err, stdout) => res.send(stdout));
}

function handler04(req, res) {
  const host = req.query.host;
  if (typeof host !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9.-]*$/.test(host)) {
    return res.sendStatus(400);
  }
  exec("nslookup " + host, (err, stdout) => res.send(stdout));
}

function handler05(req, res) {
  const command = MAINTENANCE_COMMANDS.get(req.query.action);
  if (command === undefined) {
    return res.sendStatus(400);
  }
  exec(command, (err, stdout) => res.send(stdout));
}

function handler06(req, res) {
  const host = req.query.host;
  if (SHELL_DIAGNOSTICS_ENABLED) {
    exec("traceroute " + host);
  }
  res.send("disabled");
}

app.get("/net/a", handler01);
app.get("/net/b", handler02);
app.get("/net/c", handler03);
app.get("/net/d", handler04);
app.get("/net/e", handler05);
app.get("/net/f", handler06);

module.exports = app;
