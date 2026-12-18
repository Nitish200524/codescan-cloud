const jwt = require("jsonwebtoken");
function auth(req, res, next) {
  const payload = jwt.decode(req.headers.authorization.split(" ")[1]);  // VULN: jwt
  req.user = payload;
  next();
}
