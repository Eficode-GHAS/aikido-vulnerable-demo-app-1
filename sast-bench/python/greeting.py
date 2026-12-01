import html

from flask import Flask, Response, jsonify, make_response, render_template_string, request

app = Flask(__name__)


@app.route("/greet/a")
def handler_01():
    name = request.args.get("name", "")
    return f"<h1>Hello {name}</h1>"


@app.route("/greet/b")
def handler_02():
    query = request.args.get("q", "")
    return make_response("<div>Results for " + query + "</div>")


@app.route("/greet/c")
def handler_03():
    name = request.args.get("name", "")
    return f"<h1>Hello {html.escape(name)}</h1>"


@app.route("/greet/d")
def handler_04():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)


@app.route("/greet/e")
def handler_05():
    name = request.args.get("name", "")
    return jsonify({"greeting": "Hello", "name": name})


@app.route("/greet/f")
def handler_06():
    name = request.args.get("name", "")
    return Response(f"Hello {name}", mimetype="text/plain")
