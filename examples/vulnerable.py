"""Deliberately insecure sample for trying CodeScan Cloud. Do not use any of this."""
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)
API_KEY = "sk-live-51H8exampleexampleexample"


@app.route("/user")
def user():
    uid = request.args["id"]
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args["host"]
    os.system("ping -c 1 " + host)
    return subprocess.check_output(host, shell=True)


@app.route("/load", methods=["POST"])
def load():
    data = pickle.loads(request.data)
    cfg = yaml.load(request.data)
    return str(eval(request.args["expr"]))


@app.route("/file")
def read_file():
    return open("/srv/files/" + request.args["name"]).read()


def make_token():
    token = random.randint(100000, 999999)
    return hashlib.md5(str(token).encode()).hexdigest()


def fetch(host):
    return requests.get("https://" + host + "/data", verify=False).text


if __name__ == "__main__":
    app.run(debug=True)
