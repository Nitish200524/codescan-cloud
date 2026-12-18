import express from "express";
const app = express();
app.post("/delete-user", (req, res) => {
  const { userId, isAdmin } = req.body;
  if (isAdmin) {  // VULN: authzbypass
    deleteUser(userId);
    return res.sendStatus(204);
  }
  res.sendStatus(403);
});
