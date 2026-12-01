from urllib.parse import urlparse

import requests
from flask import Flask, abort, request

app = Flask(__name__)

ALLOWED_HOSTS = {"api.example.com", "status.example.com"}

SERVICE_URLS = {
    "billing": "https://billing.internal.example.com/health",
    "search": "https://search.internal.example.com/health",
}


@app.route("/proxy/a")
def handler_01():
    url = request.args.get("url", "")
    return requests.get(url, timeout=5).text


@app.route("/proxy/b")
def handler_02():
    host = request.args.get("host", "")
    return requests.get(f"http://{host}/status", timeout=5).text


@app.route("/proxy/c")
def handler_03():
    url = request.args.get("url", "")
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        abort(400)
    return requests.get(url, timeout=5).text


@app.route("/proxy/d")
def handler_04():
    item_id = int(request.args.get("id", "0"))
    return requests.get(f"https://api.example.com/items/{item_id}", timeout=5).text


@app.route("/proxy/e")
def handler_05():
    query = request.args.get("q", "")
    return requests.get("https://api.example.com/search", params={"q": query}, timeout=5).text


@app.route("/proxy/f")
def handler_06():
    service = request.args.get("service", "")
    url = SERVICE_URLS.get(service)
    if url is None:
        abort(404)
    return requests.get(url, timeout=5).text
