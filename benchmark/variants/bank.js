let balance = 100;
app.post("/withdraw", async (req, res) => {
  const amount = Number(req.body.amount);
  if (balance >= amount) {
    await audit.log("withdraw", amount);
    balance -= amount;  // VULN: race, amount
    return res.send("ok");
  }
  res.send("no funds");
});
