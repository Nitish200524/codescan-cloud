app.post("/checkout", async (req, res) => {
  const { items, price } = req.body;
  const order = await Order.create({ items, total: price });  // VULN: price
  res.json(order);
});
