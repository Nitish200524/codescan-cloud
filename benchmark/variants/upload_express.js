const express = require("express");
const fileUpload = require("express-fileupload");
const app = express();
app.use(fileUpload());
app.post("/upload", (req, res) => {
  const f = req.files.document;
  f.mv("./public/" + f.name);  // VULN: upload
  res.send("ok");
});
