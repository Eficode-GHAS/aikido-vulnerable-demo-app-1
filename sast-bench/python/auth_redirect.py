from urllib.parse import urlparse

from flask import Flask, redirect, request, url_for

app = Flask(__name__)

TRUSTED_REDIRECT_HOSTS = {"example.com", "www.example.com"}

LANDING_PAGES = {
    "home": "/",
    "settings": "/settings",
    "billing": "/billing",
}


@app.route("/profile")
def profile():
    return "profile"


@app.route("/login/a")
def handler_01():
    target = request.args.get("next", "/")
    return redirect(target)


@app.route("/login/b")
def handler_02():
    domain = request.args.get("domain", "example.com")
    return redirect("https://" + domain + "/welcome")


@app.route("/login/c")
def handler_03():
    target = request.args.get("next", "/")
    parsed = urlparse(target)
    if (
        parsed.scheme
        or parsed.netloc
        or not target.startswith("/")
        or target.startswith("//")
        or any(ch in target for ch in "\\\t\r\n")
    ):
        target = "/"
    return redirect(target)


@app.route("/login/d")
def handler_04():
    tab = request.args.get("tab", "overview")
    return redirect(url_for("profile", tab=tab))


@app.route("/login/e")
def handler_05():
    page = request.args.get("page", "home")
    return redirect(LANDING_PAGES.get(page, "/"))


@app.route("/login/f")
def handler_06():
    target = request.args.get("next", "https://example.com/")
    parsed = urlparse(target)
    if parsed.scheme != "https" or parsed.hostname not in TRUSTED_REDIRECT_HOSTS:
        target = "https://example.com/"
    return redirect(target)
