const express = require("express");
const { Pool } = require("pg");

const app = express();
const pool = new Pool();

const ORDERS_TABLE = "orders";

async function handler01(req, res) {
  const customer = req.query.customer;
  const result = await pool.query(`SELECT id, total FROM orders WHERE customer = '${customer}'`);
  res.json(result.rows);
}

async function handler02(req, res) {
  const sort = req.query.sort || "id";
  const result = await pool.query("SELECT id, total FROM orders ORDER BY " + sort);
  res.json(result.rows);
}

async function handler03(req, res) {
  const customer = req.query.customer;
  const result = await pool.query("SELECT id, total FROM orders WHERE customer = $1", [customer]);
  res.json(result.rows);
}

async function handler04(req, res) {
  const orderId = parseInt(req.query.id, 10);
  const result = await pool.query(`SELECT id, total FROM orders WHERE id = ${orderId}`);
  res.json(result.rows);
}

async function handler05(req, res) {
  const sort = req.query.sort || "id";
  if (!["id", "total", "created_at"].includes(sort)) {
    return res.sendStatus(400);
  }
  const result = await pool.query("SELECT id, total FROM orders ORDER BY " + sort);
  res.json(result.rows);
}

async function handler06(req, res) {
  const customer = req.query.customer;
  const result = await pool.query(`SELECT id, total FROM ${ORDERS_TABLE} WHERE customer = $1`, [customer]);
  res.json(result.rows);
}

app.get("/orders/a", handler01);
app.get("/orders/b", handler02);
app.get("/orders/c", handler03);
app.get("/orders/d", handler04);
app.get("/orders/e", handler05);
app.get("/orders/f", handler06);

module.exports = app;
