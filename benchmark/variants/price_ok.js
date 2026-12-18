app.post("/checkout", requireAuth, async (req, res) => {
  const product = await Product.findById(req.body.productId);
  const qty = Number(req.body.quantity);
  if (!Number.isInteger(qty) || qty < 1 || qty > 10) return res.sendStatus(400);
  const total = product.price * qty;
  const order = await Order.create({ userId: req.user.id, total });
  res.json(order);
});
