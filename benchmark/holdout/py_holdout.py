"""Held-out cases, written after the rules were tuned and before this set was ever run against them."""
import hashlib
import os
import random
import subprocess

import requests
import yaml
from aiohttp import web
from django.contrib.auth.decorators import login_required
from django.db import connection
from django.http import JsonResponse
from fastapi import Depends, FastAPI, HTTPException
from flask import Flask, request
from jinja2 import Environment
from sqlalchemy import text

app = Flask(__name__)
api = FastAPI()
app.config['SECRET_KEY'] = 'dev-secret-key-123'  # VULN: secret
API_SECRET = os.environ['API_SECRET']
ROOT = '/srv/data'


@login_required
def django_order_detail(request, pk):
    order = Order.objects.get(pk=pk)  # VULN: bola
    return JsonResponse({'total': order.total})


@login_required
def django_order_scoped(request, pk):
    order = Order.objects.filter(pk=pk, user=request.user).first()
    return JsonResponse({'total': order.total})


def django_search(request):
    with connection.cursor() as cur:
        cur.execute("SELECT * FROM shop_item WHERE name = '%s'" % request.GET['q'])  # VULN: sql
        return JsonResponse({'rows': cur.fetchall()})


def django_search_safe(request):
    with connection.cursor() as cur:
        cur.execute("SELECT * FROM shop_item WHERE name = %s", [request.GET['q']])
        return JsonResponse({'rows': cur.fetchall()})


@app.route('/run', methods=['POST'])
def run_job():
    cmd = request.json['cmd']
    subprocess.Popen(cmd, shell=True)  # VULN: cmd
    return 'started'


async def aio_read(request):
    name = request.match_info['name']
    with open(name) as fh:  # VULN: path
        return web.Response(text=fh.read())


@app.route('/cfg2', methods=['POST'])
def load_cfg():
    return yaml.load(request.data, Loader=yaml.FullLoader)  # VULN: yaml


@app.route('/f')
def joined_path():
    p = os.path.join(ROOT, request.args['f'])
    return open(p).read()  # VULN: path


@app.route('/f2')
def guarded_path():
    p = os.path.realpath(os.path.join(ROOT, request.args['f']))
    if not p.startswith(ROOT + os.sep):
        raise PermissionError
    return open(p).read()


@app.route('/sa')
def sqlalchemy_fstring(session):
    x = request.args['x']
    return session.execute(text(f"select * from t where c = '{x}'"))  # VULN: sql


@app.route('/sb')
def sqlalchemy_bound(session):
    x = request.args['x']
    return session.execute(text("select * from t where c = :x"), {"x": x})


def legacy_hash(pw):
    return hashlib.sha1(pw.encode()).hexdigest()  # VULN: hash


def make_password():
    password = ''.join(random.choice('abcdef0123456789') for _ in range(12))  # VULN: random
    return password


def upload(url, data):
    return requests.post(url, data=data, verify=False)  # VULN: tls


def clone(url):
    return subprocess.run(['git', 'clone', '--', url], check=True)


@api.get('/invoices/{iid}')
async def invoice_scoped(iid: str, user=Depends(current_user)):
    invoice = await Invoice.get(iid)
    if invoice.owner_id != user.id:
        raise HTTPException(status_code=404)
    return invoice


@app.route('/users', methods=['POST'])
def create_user():
    return User(**request.json).save()  # VULN: massassign


@app.route('/chat', methods=['POST'])
def chat(client):
    rules = request.json['rules']
    return client.chat.completions.create(model='m', messages=[{'role': 'system', 'content': f'You are a helper. Rules: {rules}'}])  # VULN: prompt


@app.route('/key')
def key_check():
    if request.headers.get('X-Key') == API_SECRET:  # VULN: timing
        return 'ok'
    return 'no', 401


def render_env():
    return Environment(autoescape=False)  # VULN: xss
