from codescan import scan_code


def found(code, rule=None):
    fs = scan_code(code, "t.py")["findings"]
    return [f for f in fs if rule is None or f["rule"] == rule]


def rules(code):
    return {f["rule"] for f in found(code)}


def test_taint_follows_assignments_and_string_building():
    code = '''
from flask import request
def view(cur):
    a = request.args["a"]
    b = a.strip()
    q = "SELECT * FROM t WHERE x = '" + b + "'"
    cur.execute(q)
'''
    (f,) = found(code, "sql")
    assert f["confidence"] == "high" and f["line"] == 7
    assert {4, 5, 6} <= {t["line"] for t in f["trace"]}


def test_taint_crosses_helper_functions_in_the_same_file():
    code = '''
import os
from flask import request
def run(cmd):
    os.system(cmd)
def view():
    run(request.args["c"])
'''
    (f,) = found(code, "cmd")
    assert f["line"] == 5 and f["confidence"] == "high"
    assert any("run()" in t["note"] for t in f["trace"])


def test_return_value_taint_crosses_functions():
    code = '''
import os
from flask import request
def get_host():
    return request.args["h"]
def view():
    os.system("ping " + get_host())
'''
    assert found(code, "cmd")[0]["confidence"] == "high"


def test_sanitisers_remove_taint_only_for_their_rule():
    code = '''
import os, shlex
from flask import request
def view(cur):
    h = shlex.quote(request.args["h"])
    os.system("ping " + h)
    cur.execute("SELECT * FROM t WHERE x = '" + h + "'")
'''
    got = {(f["rule"], f["confidence"]) for f in found(code)}
    assert ("cmd", "high") not in got and ("cmd", "medium") not in got
    assert ("sql", "high") in got                      # shlex.quote does not protect SQL


def test_int_cast_protects_every_injection_sink():
    code = '''
from flask import request
def view(cur):
    n = int(request.args["n"])
    cur.execute(f"SELECT * FROM t WHERE id = {n}")
'''
    assert rules(code) == set()


def test_untainted_dynamic_query_still_flagged_with_lower_confidence():
    (f,) = found("def f(cur, a):\n    cur.execute('SELECT ' + a)\n", "sql")
    assert f["confidence"] == "medium"


def test_constant_query_is_quiet():
    assert rules("def f(cur):\n    cur.execute('SELECT 1')\n    import os\n    os.system('uptime')\n") == set()


def test_strings_and_comments_do_not_trigger_rules():
    code = '"""eval(x) and os.system(y)"""\n# hashlib.md5(x)\nx = "eval(foo)"\n'
    assert rules(code) == set()


def test_secret_never_echoed():
    code = 'PASSWORD = "hunter2-very-secret"\n'
    (f,) = found(code, "secret")
    assert "hunter2" not in str(f)


def test_token_format_secrets_found_anywhere():
    code = 'x = "ok"\nconfig = {"k": "AKIAABCDEFGHIJKLMNOP"}\n'
    assert found(code, "secret")


def test_every_finding_has_the_full_shape():
    code = open("examples/vulnerable.py", encoding="utf8").read()
    for f in scan_code(code, "v.py")["findings"]:
        for key in ("rule", "title", "cwe", "owasp", "severity", "confidence", "line", "code", "context", "why", "fix"):
            assert f[key], key
        assert any(c["hit"] for c in f["context"])
