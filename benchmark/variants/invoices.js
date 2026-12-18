app.get("/invoices/:id", async (req, res) => {
  const invoice = await Invoice.findById(req.params.id);  // VULN: bola
  res.json(invoice);
});
app.delete("/invoices/:id", async (req, res) => {
  await Invoice.findByIdAndDelete(req.params.id);  // VULN: noauth
  res.sendStatus(204);
});
