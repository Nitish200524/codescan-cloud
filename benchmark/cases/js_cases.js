// Benchmark corpus (JavaScript / Express). A line ending in a VULN marker comment must be reported with that rule on that line.
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { exec, execFile } = require('child_process');
const jwt = require('jsonwebtoken');
const axios = require('axios');
const router = express.Router();
const API_KEY = process.env.API_KEY;
const SECRET = "live-signing-key-9f8e7d"; // VULN: secret

router.get('/u', requireAuth, async (req, res) => {
  const id = req.query.id;
  const rows = await db.query("SELECT * FROM users WHERE id = " + id); // VULN: sql
  res.json(rows);
});

router.get('/u2', async (req, res) => {
  const rows = await db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`); // VULN: sql
  res.json(rows);
});

router.get('/u3', async (req, res) => {
  const rows = await db.query('SELECT * FROM users WHERE id = $1', [req.query.id]);
  res.json(rows);
});

router.get('/u4', async (req, res) => {
  const id = parseInt(req.query.id, 10);
  const rows = await db.query('SELECT * FROM users WHERE id = ' + id);
  res.json(rows);
});

router.post('/zip', (req, res) => {
  exec('zip -r out.zip ' + req.body.dir, () => res.end()); // VULN: cmd
});

router.post('/zip2', (req, res) => {
  execFile('zip', ['-r', 'out.zip', req.body.dir], () => res.end());
});

router.get('/calc', (req, res) => {
  res.json({ v: eval(req.query.expr) }); // VULN: eval
});

router.get('/file', (req, res) => {
  const f = req.query.name;
  fs.readFile('/srv/files/' + f, (e, d) => res.send(d)); // VULN: path
});

router.get('/file2', (req, res) => {
  const f = path.basename(req.query.name);
  fs.readFile('/srv/files/' + f, (e, d) => res.send(d));
});

router.get('/fetch', async (req, res) => {
  const r = await axios.get(req.query.url); // VULN: ssrf
  res.json(r.data);
});

router.get('/go', (req, res) => {
  res.redirect(req.query.next); // VULN: redirect
});

router.get('/hi', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>'); // VULN: xss
});

router.get('/hi2', (req, res) => {
  res.json({ hello: req.query.name });
});

router.post('/login', async (req, res) => {
  const user = await User.findOne({ username: req.body.username, password: req.body.password }); // VULN: nosql
  res.json(user);
});

router.post('/login2', async (req, res) => {
  const user = await User.findOne({ username: String(req.body.username) });
  res.json(user);
});

router.post('/users', async (req, res) => {
  const user = await User.create(req.body); // VULN: massassign
  res.json(user);
});

router.post('/users2', async (req, res) => {
  const { name, email } = req.body;
  const user = await User.create({ name, email });
  res.json(user);
});

router.post('/orders/:id/refund', requireAuth, async (req, res) => {
  const order = await Order.findById(req.params.id); // VULN: bola
  if (order.status !== 'delivered') return res.status(400).end();
  const amount = req.body.amount || order.total;
  await wallet.credit(req.user.id, amount); // VULN: amount, race
  order.status = 'refunded';
  await order.save();
  res.json({ ok: true });
});

router.post('/orders/:id/refund2', requireAuth, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });
  if (!order) return res.sendStatus(404);
  const amount = req.body.amount;
  if (!(amount > 0 && amount <= order.total)) return res.sendStatus(400);
  const claimed = await Order.updateOne({ _id: order.id, status: 'delivered' }, { $set: { status: 'refunded' } });
  if (claimed.modifiedCount !== 1) return res.sendStatus(409);
  await wallet.credit(req.user.id, amount);
  res.json({ ok: true });
});

function weakHash(pw) {
  return crypto.createHash('md5').update(pw).digest('hex'); // VULN: hash
}

function okHash(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function sessionId() {
  const sessionId = Math.random().toString(36).slice(2); // VULN: random
  return sessionId;
}

function agent() {
  return new https.Agent({ rejectUnauthorized: false }); // VULN: tls
}

function setCookie(res, v) {
  res.cookie('sid', v, { httpOnly: false }); // VULN: cookie
}

function decode(t) {
  return jwt.decode(t); // VULN: jwt
}

function same(token, supplied) {
  return supplied === token; // VULN: timing
}

app.use(cors({ origin: '*', credentials: true })); // VULN: cors
