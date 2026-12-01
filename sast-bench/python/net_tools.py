import os
import shlex
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)

MAINTENANCE_COMMANDS = {
    "disk": "df -h",
    "uptime": "uptime",
    "memory": "free -m",
}

SHELL_DIAGNOSTICS_ENABLED = False


@app.route("/net/a")
def handler_01():
    host = request.args.get("host", "")
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/net/b")
def handler_02():
    host = request.args.get("host", "")
    result = subprocess.run(f"nslookup {host}", shell=True, capture_output=True, text=True)
    return result.stdout


@app.route("/net/c")
def handler_03():
    host = request.args.get("host", "")
    result = subprocess.run(["ping", "-c", "1", "--", host], capture_output=True, text=True)
    return result.stdout


@app.route("/net/d")
def handler_04():
    host = request.args.get("host", "")
    result = subprocess.run("nslookup " + shlex.quote(host), shell=True, capture_output=True, text=True)
    return result.stdout


@app.route("/net/e")
def handler_05():
    action = request.args.get("action", "")
    command = MAINTENANCE_COMMANDS.get(action)
    if command is None:
        abort(400)
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    return result.stdout


@app.route("/net/f")
def handler_06():
    host = request.args.get("host", "")
    if SHELL_DIAGNOSTICS_ENABLED:
        os.system("traceroute " + host)
    return "disabled"
