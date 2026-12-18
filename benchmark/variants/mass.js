app.put("/users/:id", requireAuth, async (req, res) => {
  const user = await User.findByIdAndUpdate(req.params.id, req.body);  // VULN: bola, massassign
  res.json(user);
});
