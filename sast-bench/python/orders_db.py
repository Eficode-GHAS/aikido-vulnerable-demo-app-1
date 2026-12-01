import sqlite3

from flask import Flask, abort, jsonify, request

app = Flask(__name__)

DB_PATH = "orders.db"
ORDERS_TABLE = "orders"


def _conn():
    return sqlite3.connect(DB_PATH)


@app.route("/orders/a")
def handler_01():
    customer = request.args.get("customer", "")
    cur = _conn().cursor()
    cur.execute(f"SELECT id, total FROM orders WHERE customer = '{customer}'")
    return jsonify(cur.fetchall())


@app.route("/orders/b")
def handler_02():
    sort = request.args.get("sort", "id")
    cur = _conn().cursor()
    cur.execute("SELECT id, total FROM orders ORDER BY " + sort)
    return jsonify(cur.fetchall())


@app.route("/orders/c")
def handler_03():
    customer = request.args.get("customer", "")
    cur = _conn().cursor()
    cur.execute("SELECT id, total FROM orders WHERE customer = ?", (customer,))
    return jsonify(cur.fetchall())


@app.route("/orders/d")
def handler_04():
    order_id = int(request.args.get("id", "0"))
    cur = _conn().cursor()
    cur.execute(f"SELECT id, total FROM orders WHERE id = {order_id}")
    return jsonify(cur.fetchall())


@app.route("/orders/e")
def handler_05():
    sort = request.args.get("sort", "id")
    if sort not in ("id", "total", "created_at"):
        abort(400)
    cur = _conn().cursor()
    cur.execute("SELECT id, total FROM orders ORDER BY " + sort)
    return jsonify(cur.fetchall())


@app.route("/orders/f")
def handler_06():
    customer = request.args.get("customer", "")
    cur = _conn().cursor()
    cur.execute(f"SELECT id, total FROM {ORDERS_TABLE} WHERE customer = ?", (customer,))
    return jsonify(cur.fetchall())
