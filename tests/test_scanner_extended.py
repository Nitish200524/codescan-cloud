"""Tests for import-alias resolution, the extra rules and false-positive handling."""
import pytest

from scanner import scan


def rules(code):
    return [(f["cwe"], f["line"]) for f in scan(code)]


# ---- import aliases ---------------------------------------------------------------------
@pytest.mark.parametrize(
    "code, cwe",
    [
        ("from hashlib import md5\nmd5(b'x')\n", "CWE-327"),
        ("import hashlib as h\nh.sha1(b'x')\n", "CWE-327"),
        ("from os import system\nsystem('ls ' + p)\n", "CWE-78"),
        ("from subprocess import run\nrun(cmd, shell=True)\n", "CWE-78"),
        ("import pickle as pk\npk.loads(d)\n", "CWE-502"),
        ("from pickle import loads\nloads(d)\n", "CWE-502"),
        ("from yaml import load\nload(d)\n", "CWE-502"),
        ("import subprocess as sp\nsp.Popen(c, shell=True)\n", "CWE-78"),
    ],
)
def test_import_aliases_are_resolved(code, cwe):
    assert [f["cwe"] for f in scan(code)] == [cwe]


# ---- new rules --------------------------------------------------------------------------
def test_insecure_randomness_for_token():
    assert rules("import random\ntoken = random.randint(0, 999999)\n") == [("CWE-330", 2)]


def test_random_for_non_sensitive_name_is_fine():
    assert scan("import random\ndice = random.randint(1, 6)\n") == []


def test_secrets_module_is_fine():
    assert scan("import secrets\ntoken = secrets.token_hex(16)\n") == []


def test_xss_render_template_string_dynamic():
    code = "from flask import render_template_string\nrender_template_string('<p>' + name)\n"
    assert rules(code) == [("CWE-79", 2)]


def test_xss_markup_fstring():
    assert rules("from markupsafe import Markup\nMarkup(f'<b>{x}</b>')\n") == [("CWE-79", 2)]


def test_jinja_autoescape_off():
    assert rules("import jinja2\njinja2.Environment(autoescape=False)\n") == [("CWE-79", 2)]


def test_jwt_verify_false():
    assert rules("import jwt\njwt.decode(t, key, verify=False)\n") == [("CWE-347", 2)]


def test_jwt_verify_signature_option_false():
    code = "import jwt\njwt.decode(t, key, options={'verify_signature': False})\n"
    assert rules(code) == [("CWE-347", 2)]


def test_jwt_none_algorithm():
    assert rules("import jwt\njwt.decode(t, key, algorithms=['none'])\n") == [("CWE-347", 2)]


def test_jwt_pinned_algorithm_is_safe():
    assert scan("import jwt\njwt.decode(t, key, algorithms=['HS256'])\n") == []


def test_tempfile_mktemp():
    assert rules("import tempfile\ntempfile.mktemp()\n") == [("CWE-377", 2)]


def test_world_writable_chmod():
    assert rules("import os\nos.chmod(p, 0o777)\n") == [("CWE-732", 2)]


def test_private_chmod_is_safe():
    assert scan("import os\nos.chmod(p, 0o600)\n") == []


def test_ssrf_dynamic_url():
    assert rules("import requests\nrequests.get('http://' + host + '/x')\n") == [("CWE-918", 2)]


def test_requests_with_constant_url_is_safe():
    assert scan("import requests\nrequests.get('https://example.com')\n") == []


def test_ssl_unverified_context():
    assert rules("import ssl\nctx = ssl._create_unverified_context()\n") == [("CWE-295", 2)]


def test_ssl_check_hostname_false_and_cert_none():
    code = "import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False\nctx.verify_mode = ssl.CERT_NONE\n"
    assert rules(code) == [("CWE-295", 3), ("CWE-295", 4)]


def test_django_debug_true():
    assert rules("DEBUG = True\n") == [("CWE-489", 1)]


def test_marshal_loads():
    assert rules("import marshal\nmarshal.loads(d)\n") == [("CWE-502", 2)]


def test_hashlib_new_md5_and_usedforsecurity():
    assert rules("import hashlib\nhashlib.new('md5')\n") == [("CWE-327", 2)]
    assert scan("import hashlib\nhashlib.md5(b'x', usedforsecurity=False)\n") == []


def test_secret_in_keyword_argument_and_dict_and_attribute():
    code = "connect(password='hunter2')\ncfg = {'api_key': 'abc123'}\nself.token = 'xyz'\n"
    assert [f["line"] for f in scan(code)] == [1, 2, 3]
    assert all(f["code"] == "[secret hidden]" for f in scan(code))


def test_annotated_secret_assignment():
    assert rules("api_key: str = 'abc'\n") == [("CWE-798", 1)]


# ---- false-positive handling -------------------------------------------------------------
def test_names_that_are_locations_not_secrets():
    assert scan("token_url = 'https://auth.example.com/token'\npassword_field = 'pw'\n") == []


def test_constant_concatenation_is_not_dynamic_sql():
    assert scan("cur.execute('SELECT * ' + 'FROM t')\n") == []


def test_fstring_without_placeholders_is_not_dynamic():
    assert scan("cur.execute(f'SELECT 1')\n") == []


def test_query_built_with_augmented_assignment():
    code = "q = 'SELECT * FROM t WHERE 1=1'\nq += ' AND a=' + a\ncur.execute(q)\n"
    assert ("CWE-89", 3) in rules(code)


def test_one_finding_per_rule_per_line():
    findings = scan("import hashlib\nx = (hashlib.md5(a), hashlib.md5(b))\n")
    assert len(findings) == 1


def test_empty_secret_is_ignored():
    assert scan("password = ''\n") == []
