const express = require("express");
const app = express();

app.get("/admin", (req, res) => {

    const role = req.query.role;

    if (role === "admin") {  // VULN: authzbypass
        return res.send("Welcome Admin");
    }

    res.status(403).send("Forbidden");
});

app.listen(3000);
