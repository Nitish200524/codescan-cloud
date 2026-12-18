import pytest

from codescan import scan_code
from codescan.lexer import strip
from codescan.langs import detect_language


def rules(code, name):
    return {f["rule"] for f in scan_code(code, name)["findings"]}


@pytest.mark.parametrize("name,expected", [
    ("orders_api.js", {"sql", "cmd", "secret", "xss", "massassign", "cookie", "random"}),
    ("OrderController.java", {"sql", "hash"}),
    ("orders.go", {"sql", "cmd", "ssrf", "tls"}),
    ("OrderController.php", {"sql", "xss", "path"}),
    ("orders_controller.rb", {"sql", "cmd"}),
    ("OrdersController.cs", {"sql"}),
    ("vulnerable.c", {"memory", "cmd", "fmtstr"}),
    ("vulnerable.py", {"sql", "cmd", "pickle", "eval", "tls", "secret", "yaml", "path", "random", "hash", "debug"}),
])
def test_examples_report_the_expected_rules(name, expected):
    code = open(f"examples/{name}", encoding="utf8").read()
    assert expected <= rules(code, name)


@pytest.mark.parametrize("lang,code", [
    ("javascript", "// eval(req.query.x)\n/* exec('rm ' + req.body.f) */\nconst s = \"eval(req.query.x)\";\nconst t = 'document.write(' + 1 + ')';\n"),
    ("java", "// Runtime.getRuntime().exec(request.getParameter(\"c\"));\nString s = \"Runtime.getRuntime().exec(x)\";\n"),
    ("go", "// exec.Command(\"sh\", \"-c\", r.FormValue(\"c\"))\nvar s = `exec.Command(\"sh\")`\n"),
    ("php", "<?php\n// system($_GET['c']);\n# eval($_POST['x']);\n$s = 'system($_GET[c])';\n"),
    ("ruby", "# system(params[:c])\ns = 'system(params[:c])'\n"),
    ("c", "/* system(argv[1]); */\n// gets(buf);\nconst char *s = \"gets(buf)\";\n"),
])
def test_comments_and_strings_are_ignored(lang, code):
    assert rules(code, "x." + {"javascript": "js", "java": "java", "go": "go", "php": "php", "ruby": "rb", "c": "c"}[lang]) == set()


def test_masking_keeps_line_numbers():
    code = "a = `x\ny ${b} z`;\n// c\nd = 1;\n"
    nocomment, masked = strip(code, "javascript")
    assert nocomment.count("\n") == code.count("\n") and masked.count("\n") == code.count("\n")


def test_js_regex_literal_with_slashes_does_not_start_a_comment():
    code = "const r = /https?:\\/\\//;\nconst q = db.query('SELECT * FROM t WHERE a = ' + req.query.a);\n"
    assert "sql" in rules(code, "x.js")


def test_template_literal_interpolation_is_followed():
    code = "app.get('/x', (req, res) => {\n  db.query(`SELECT * FROM t WHERE a = '${req.query.a}'`);\n});\n"
    (f,) = [f for f in scan_code(code, "x.js")["findings"] if f["rule"] == "sql"]
    assert f["confidence"] == "high"


@pytest.mark.parametrize("name,code,lang", [
    ("a.ts", "", "typescript"), ("a.tsx", "", "typescript"), ("a.cpp", "", "cpp"),
    ("noext", "<?php echo 1;", "php"), ("noext", "package main\nfunc main() {}\n", "go"), ("noext", "def f():\n    pass\n", "python"),
])
def test_language_detection(name, code, lang):
    assert detect_language(name, code) == lang


def test_explicit_language_wins_over_extension():
    assert detect_language("a.txt", "x", "ruby") == "ruby"


def test_broken_code_in_other_languages_does_not_crash():
    for name in ("a.js", "a.java", "a.go", "a.php", "a.rb", "a.cs", "a.c"):
        scan_code("}}} ((( \"unterminated\n`x ${ {{\n", name)
        scan_code("", name)
