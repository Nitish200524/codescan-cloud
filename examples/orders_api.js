// Express order service: looks tidy, and has an access-control bug, a money bug, a race and an injection.
const express = require('express');
const crypto = require('crypto');
const { exec } = require('child_process');
const router = express.Router();

const JWT_SECRET = 'prod-signing-secret-2024';

router.get('/orders/search', requireAuth, async (req, res) => {
  const term = req.query.q;
  const rows = await db.query("SELECT * FROM orders WHERE note LIKE '%" + term + "%'");
  res.send('<h1>Results for ' + term + '</h1>' + JSON.stringify(rows));
});

router.post('/orders/:id/refund', requireAuth, async (req, res) => {
  const order = await Order.findById(req.params.id);
  if (order.status !== 'delivered') return res.status(400).json({ error: 'Not eligible' });
  const amount = req.body.amount || order.total;
  await wallet.credit(req.user.id, amount);
  order.status = 'refunded';
  await order.save();
  res.json({ ok: true });
});

router.post('/reports/export', requireAuth, (req, res) => {
  exec(`tar czf /tmp/${req.body.name}.tgz /var/reports`, (err) => res.json({ ok: !err }));
});

router.post('/session', (req, res) => {
  const sid = Math.random().toString(36).slice(2);
  res.cookie('sid', sid, { httpOnly: false });
  res.json({ sid });
});

router.post('/users', async (req, res) => {
  const user = await User.create(req.body);
  res.json(user);
});

module.exports = router;
