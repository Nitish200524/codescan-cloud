import pytest

from scanner import scan


def rules(code):
    return [(f["cwe"], f["line"]) for f in scan(code)]


def test_sql_injection_fstring():
    code = 'cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
    assert rules(code) == [("CWE-89", 1)]


def test_sql_injection_via_built_variable():
    code = 'q = "SELECT * FROM t WHERE a=" + a\ncur.execute(q)\n'
    assert ("CWE-89", 2) in rules(code)


def test_sql_parameterised_is_safe():
    assert scan('cur.execute("SELECT * FROM t WHERE id=%s", (uid,))\n') == []


def test_command_injection_os_system():
    assert rules('import os\nos.system("ls " + path)\n') == [("CWE-78", 2)]


def test_command_injection_subprocess_shell():
    code = 'import subprocess\nsubprocess.run(cmd, shell=True)\n'
    assert rules(code) == [("CWE-78", 2)]


def test_subprocess_list_without_shell_is_safe():
    assert scan('import subprocess\nsubprocess.run(["ls", path])\n') == []


def test_code_injection_eval():
    assert rules("eval(user_input)\n") == [("CWE-95", 1)]


def test_code_injection_exec():
    assert rules("exec(user_input)\n") == [("CWE-95", 1)]


def test_eval_of_literal_is_ignored():
    assert scan('eval("1+1")\n') == []


def test_unsafe_deserialization_pickle():
    assert rules("import pickle\npickle.loads(data)\n") == [("CWE-502", 2)]


def test_unsafe_yaml_load():
    findings = scan("import yaml\nyaml.load(data)\n")
    assert [(f["cwe"], f["severity"]) for f in findings] == [("CWE-502", "Medium")]


def test_yaml_safe_loader_is_safe():
    assert scan("import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n") == []


def test_path_traversal_open():
    assert rules('open("/data/" + name)\n') == [("CWE-22", 1)]


def test_weak_hash_md5_and_sha1():
    code = "import hashlib\nhashlib.md5(x)\nhashlib.sha1(x)\n"
    assert rules(code) == [("CWE-327", 2), ("CWE-327", 3)]


def test_tls_verification_disabled():
    assert rules("import requests\nrequests.get(url, verify=False)\n") == [("CWE-295", 2)]


def test_debug_mode_enabled():
    assert rules("app.run(debug=True)\n") == [("CWE-489", 1)]


def test_hardcoded_secret_is_reported_and_hidden():
    findings = scan('API_KEY = "sk-live-123456"\n')
    assert [f["cwe"] for f in findings] == ["CWE-798"]
    assert findings[0]["code"] == "[secret hidden]"
    assert "sk-live" not in str(findings)


def test_secret_read_from_environment_is_safe():
    assert scan('import os\napi_key = os.environ["API_KEY"]\n') == []


def test_findings_have_required_fields_and_are_sorted():
    code = "eval(x)\nimport hashlib\nhashlib.md5(x)\n"
    findings = scan(code)
    assert [f["line"] for f in findings] == sorted(f["line"] for f in findings)
    for f in findings:
        assert {"title", "cwe", "severity", "fix", "line", "code"} <= f.keys()


def test_safe_code_has_no_findings():
    code = '''
import hashlib
import json
import subprocess


def run(path, uid, cur):
    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
    subprocess.run(["ls", path], check=True)
    digest = hashlib.sha256(path.encode()).hexdigest()
    return json.dumps({"digest": digest})
'''
    assert scan(code) == []


def test_syntax_error_raises():
    with pytest.raises(SyntaxError):
        scan("def broken(:\n")
