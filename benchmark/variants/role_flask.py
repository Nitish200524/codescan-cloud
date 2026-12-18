from flask import Flask, request
app = Flask(__name__)

@app.route("/admin/users")
def admin_users():
    if request.args.get("role") == "admin":  # VULN: authzbypass
        return "all users"
    return "denied", 403

@app.route("/panel")
def panel():
    if request.headers.get("X-Is-Admin") == "true":  # VULN: authzbypass
        return "panel"
    return "denied", 403
