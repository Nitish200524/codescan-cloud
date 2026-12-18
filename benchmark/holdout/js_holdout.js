// Held-out cases (JavaScript), written after the rules were tuned.
const express = require('express');
const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const crypto = require('crypto');
const app = express();

app.get('/log', (req, res) => {
  const out = cp.execSync(`git log -n ${req.query.n}`); // VULN: cmd
  res.send(out.toString());
});

app.get('/dl/:f', (req, res) => {
  fs.createReadStream(path.join('/srv/files', req.params.f)).pipe(res); // VULN: path
});

app.post('/run', (req, res) => {
  const fn = new Function(req.body.code); // VULN: eval
  res.json({ r: fn() });
});

app.get('/p/:id', requireAuth, async (req, res) => {
  const post = await Post.findOne({ _id: req.params.id, author: req.user.id });
  res.json(post);
});

app.put('/p/:id', requireAuth, async (req, res) => {
  const post = await Post.findById(req.params.id); // VULN: bola
  post.title = req.body.title;
  await post.save();
  res.json(post);
});

function showHash() {
  document.getElementById('out').innerHTML = location.hash; // VULN: xss
}

function roll() {
  return Math.floor(Math.random() * 6) + 1;
}

function newToken() {
  return crypto.randomBytes(32).toString('hex');
}

app.get('/echo', (req, res) => {
  res.send(req.query.q); // VULN: xss
});

app.get('/search', async (req, res) => {
  const rows = await pool.query('SELECT * FROM items WHERE name LIKE $1', ['%' + req.query.q + '%']);
  res.json(rows);
});

app.get('/search2', async (req, res) => {
  const rows = await pool.query("SELECT * FROM items WHERE name LIKE '%" + req.query.q + "%'"); // VULN: sql
  res.json(rows);
});
