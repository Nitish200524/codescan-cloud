"""Benchmark corpus (Python). A line ending in a VULN marker comment must be reported with that rule on that line; every other line must stay quiet.
Written by the author as a regression suite: it measures the rules against cases the author thought of, not the world."""
import hashlib
import os
import pickle
import secrets
import shlex
import sqlite3
import subprocess
import random
import yaml
import requests
import jwt
from flask import Flask, request, redirect, send_file, render_template_string, jsonify
from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel, Field

app = Flask(__name__)
api = FastAPI()
API_KEY = os.environ["API_KEY"]
PASSWORD_URL = "https://example.com/reset"
db = sqlite3.connect("x.db")


# ---------------------------------------------------------------- injection: vulnerable
@app.route("/u")
def sql_fstring():
    uid = request.args.get("id")
    cur = db.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")  # VULN: sql
    return jsonify(cur.fetchall())


@app.route("/u2")
def sql_concat():
    name = request.form["name"]
    q = "SELECT * FROM users WHERE name = '" + name + "'"
    db.execute(q)  # VULN: sql
    return "ok"


@app.route("/u3")
def sql_percent():
    name = request.args["n"]
    db.execute("SELECT * FROM t WHERE n = '%s'" % name)  # VULN: sql
    return "ok"


@app.route("/ping")
def cmd_shell():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)  # VULN: cmd
    return "ok"


@app.route("/ping2")
def cmd_subprocess():
    host = request.args.get("host")
    subprocess.run(f"nslookup {host}", shell=True)  # VULN: cmd
    return "ok"


@app.route("/calc")
def eval_input():
    expr = request.args.get("e")
    return str(eval(expr))  # VULN: eval


@app.route("/load", methods=["POST"])
def pickle_body():
    return str(pickle.loads(request.data))  # VULN: pickle


@app.route("/cfg", methods=["POST"])
def yaml_body():
    return jsonify(yaml.load(request.data))  # VULN: yaml


@app.route("/dl")
def path_traversal():
    name = request.args.get("f")
    return send_file("/srv/files/" + name)  # VULN: path


@app.route("/dl2")
def path_open():
    name = request.args.get("f")
    with open("/srv/files/" + name) as fh:  # VULN: path
        return fh.read()


@app.route("/fetch")
def ssrf():
    url = request.args.get("url")
    return requests.get(url).text  # VULN: ssrf


@app.route("/go")
def open_redirect():
    return redirect(request.args.get("next"))  # VULN: redirect


@app.route("/hi")
def reflected_xss():
    name = request.args.get("name")
    return "<h1>Hello " + name + "</h1>"  # VULN: xss


@app.route("/tpl")
def ssti():
    return render_template_string("<p>" + request.args.get("t") + "</p>")  # VULN: ssti


def helper_runs(cmd):
    os.system(cmd)  # VULN: cmd


@app.route("/via-helper")
def interprocedural():
    helper_runs(request.args.get("c"))
    return "ok"


# ---------------------------------------------------------------- injection: safe look-alikes
@app.route("/s1")
def sql_param():
    uid = request.args.get("id")
    db.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return "ok"


@app.route("/s2")
def sql_int():
    uid = int(request.args.get("id"))
    db.execute(f"SELECT * FROM users WHERE id = {uid}")
    return "ok"


@app.route("/s3")
def cmd_list():
    host = request.args.get("host")
    subprocess.run(["nslookup", host], check=True)
    return "ok"


@app.route("/s4")
def cmd_quote():
    host = shlex.quote(request.args.get("host"))
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/s5")
def yaml_safe():
    return jsonify(yaml.safe_load(request.data))


@app.route("/s6")
def path_guard():
    from werkzeug.utils import secure_filename
    name = secure_filename(request.args.get("f"))
    return send_file("/srv/files/" + name)


@app.route("/s7")
def constant_query():
    db.execute("SELECT count(*) FROM users")
    os.system("uptime")
    return "ok"


@app.route("/s8")
def xss_escaped():
    from markupsafe import escape
    return "<h1>Hello " + str(escape(request.args.get("name"))) + "</h1>"


@app.route("/s9")
def json_response():
    return jsonify({"name": request.args.get("name")})


@app.route("/s10")
def fixed_redirect():
    return redirect("/home")


# ---------------------------------------------------------------- crypto, config, secrets
def weak_hash(pw):
    return hashlib.md5(pw.encode()).hexdigest()  # VULN: hash


def sha_ok(data):
    return hashlib.sha256(data).hexdigest()


def md5_checksum(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def weak_token():
    token = random.randint(100000, 999999)  # VULN: random
    return token


def good_token():
    token = secrets.token_urlsafe(32)
    return token


def dice():
    return random.randint(1, 6)


def tls_off(url):
    return requests.get(url, verify=False)  # VULN: tls


def tls_on(url):
    return requests.get(url, timeout=5)


def jwt_unverified(tok):
    return jwt.decode(tok, options={"verify_signature": False})  # VULN: jwt


def jwt_verified(tok):
    return jwt.decode(tok, "key", algorithms=["HS256"])


PASSWORD = "hunter2-prod"  # VULN: secret
DB_PASSWORD = os.environ.get("DB_PASSWORD")
TOKEN_URL = "https://example.com/token"


def serve():
    app.run(debug=True)  # VULN: debug


def cors_open(app2):
    from fastapi.middleware.cors import CORSMiddleware
    app2.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)  # VULN: cors


def compare_token(supplied, token):
    return supplied == token  # VULN: timing


def compare_ok(supplied, token):
    import hmac
    return hmac.compare_digest(supplied, token)


# ---------------------------------------------------------------- access control and business logic
class RefundBody(BaseModel):
    amount: float | None = None


class CappedBody(BaseModel):
    amount: float = Field(gt=0, le=500)


@api.post("/orders/{oid}/refund-vuln")
async def refund_vuln(oid: str, body: RefundBody, user=Depends(auth)):
    order = await Order.find_by_id(oid)  # VULN: bola
    amount = body.amount or order.total
    await Wallet.credit(user.id, amount)  # VULN: amount
    return {"ok": True}


@api.get("/orders/{oid}")
async def read_other_users_order(oid: str, user=Depends(auth)):
    order = await Order.find_by_id(oid)  # VULN: bola
    return order


@api.get("/orders-ok/{oid}")
async def read_own_order(oid: str, user=Depends(auth)):
    order = await Order.find_by_id(oid)
    if order.user_id != user.id:
        raise HTTPException(status_code=404)
    return order


@api.get("/orders-scoped/{oid}")
async def read_scoped_order(oid: str, user=Depends(auth)):
    return await Order.find_one(Order.id == oid, Order.user_id == user.id)


@api.get("/admin/orders/{oid}")
async def admin_read(oid: str, user=Depends(auth)):
    if not user.is_admin:
        raise HTTPException(status_code=403)
    return await Order.find_by_id(oid)


@api.post("/orders/{oid}/refund-ok")
async def refund_ok(oid: str, body: RefundBody, user=Depends(auth)):
    order = await Order.find_by_id(oid)
    if order.user_id != user.id:
        raise HTTPException(status_code=404)
    amount = body.amount or order.total
    if amount <= 0 or amount > order.total:
        raise HTTPException(status_code=400)
    await Wallet.credit(user.id, amount)
    return {"ok": True}


@api.post("/orders/{oid}/refund-capped")
async def refund_capped(oid: str, body: CappedBody, user=Depends(auth)):
    order = await Order.find_by_id(oid)
    if order.user_id != user.id:
        raise HTTPException(status_code=404)
    await Wallet.credit(user.id, body.amount)
    return {"ok": True}


@api.post("/coupons/{cid}/redeem")
async def redeem(cid: str, user=Depends(auth)):
    coupon = await Coupon.find_by_id(cid)
    if coupon.used:
        raise HTTPException(status_code=400)
    await Wallet.credit(user.id, coupon.value)  # VULN: race
    coupon.used = True
    await coupon.save()
    return {"ok": True}


@api.post("/coupons/{cid}/redeem-atomic")
async def redeem_atomic(cid: str, user=Depends(auth)):
    won = await Coupon.update_one({"_id": cid, "used": False}, {"$set": {"used": True}})
    if won.modified_count != 1:
        raise HTTPException(status_code=409)
    await Wallet.credit(user.id, 5)
    return {"ok": True}


@api.delete("/posts/{pid}")
async def delete_anonymous(pid: str):
    post = await Post.find_by_id(pid)  # VULN: noauth
    await post.delete()
    return {"ok": True}
