import express from "express";
import jwt from "jsonwebtoken";

const app = express();

app.get("/profile", (req, res) => {

    const token = req.headers.authorization?.split(" ")[1];

    if (!token) {
        return res.status(401).send("Unauthorized");
    }

    const decoded = jwt.decode(token);  // VULN: jwt

    res.json(decoded);
});

app.listen(3000);
