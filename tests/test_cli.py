import json

import pytest

from codescan.cli import main


@pytest.fixture()
def vuln(tmp_path):
    f = tmp_path / "v.py"
    f.write_text('import os\nfrom flask import request\ndef v():\n    os.system("x " + request.args["h"])\n')
    return str(f)


def test_text_report_and_exit_code(vuln, capsys):
    assert main([vuln, "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "Command Injection" in out and "score" in out


def test_fail_on_threshold(vuln):
    assert main([vuln, "--fail-on", "high"]) == 1
    assert main([vuln, "--fail-on", "critical"]) == 0


def test_json_and_sarif_are_valid(vuln, capsys):
    main([vuln, "--format", "json"])
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule"] == "cmd"
    main([vuln, "--format", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"][0]["ruleId"] == "cmd"


def test_folders_skip_vendored_directories(tmp_path, capsys):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("eval(process.argv[2])")
    (tmp_path / "app.js").write_text("const a = 1;\n")
    main([str(tmp_path), "--format", "json"])
    assert json.loads(capsys.readouterr().out)["files"][0]["name"].endswith("app.js")


def test_nothing_to_scan(tmp_path, capsys):
    assert main([str(tmp_path)]) == 2


def test_markdown_report(vuln, capsys):
    main([vuln, "--format", "markdown"])
    assert "## [High] Command Injection" in capsys.readouterr().out
