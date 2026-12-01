import os

from flask import Flask, abort, request, send_file, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)

DOCS_DIR = "/srv/app/documents"


@app.route("/docs/a")
def handler_01():
    name = request.args.get("name", "")
    with open(os.path.join(DOCS_DIR, name)) as fh:
        return fh.read()


@app.route("/docs/b")
def handler_02():
    name = request.args.get("name", "")
    return send_file(DOCS_DIR + "/" + name)


@app.route("/docs/c")
def handler_03():
    name = request.args.get("name", "")
    return send_from_directory(DOCS_DIR, name)


@app.route("/docs/d")
def handler_04():
    name = secure_filename(request.args.get("name", ""))
    with open(os.path.join(DOCS_DIR, name)) as fh:
        return fh.read()


@app.route("/docs/e")
def handler_05():
    name = request.args.get("name", "")
    full_path = os.path.realpath(os.path.join(DOCS_DIR, name))
    if not full_path.startswith(DOCS_DIR + os.sep):
        abort(403)
    with open(full_path) as fh:
        return fh.read()


@app.route("/docs/f")
def handler_06():
    name = request.args.get("name", "")
    if name not in ("terms.txt", "privacy.txt", "imprint.txt"):
        abort(404)
    with open(os.path.join(DOCS_DIR, name)) as fh:
        return fh.read()
