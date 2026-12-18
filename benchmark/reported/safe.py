from flask import Flask, request
import sqlite3
app = Flask(__name__)
@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    conn = sqlite3.connect("users.db")
    result = conn.execute(
        "SELECT * FROM users WHERE id = ?",
        (user_id,)
    ).fetchall()
    return str(result)
