import json

import app

CLIENT = "123e4567-e89b-12d3-a456-426614174000"


def event(method="POST", path="/scan", body=None, client=CLIENT):
    return {
        "requestContext": {"http": {"method": method}},
        "rawPath": path,
        "headers": {"x-client-id": client} if client else {},
        "body": json.dumps(body) if body is not None else None,
    }


def test_home_page_has_security_headers():
    r = app.handler(event("GET", "/"), None)
    assert r["statusCode"] == 200
    assert r["headers"]["x-frame-options"] == "DENY"
    assert "content-security-policy" in r["headers"]


def test_bad_client_id_rejected():
    assert app.handler(event(client="nope", body={"code": "x=1"}), None)["statusCode"] == 400


def test_oversize_input_rejected_by_bytes():
    # 60,000 chars but 120,000 bytes
    r = app.handler(event(body={"code": "é" * 60_000}), None)
    assert r["statusCode"] == 413


def test_syntax_error_returns_400():
    r = app.handler(event(body={"code": "def broken(:"}), None)
    assert r["statusCode"] == 400


def test_scan_scores_and_does_not_store_code(monkeypatch):
    stored = []

    class FakeTable:
        def put_item(self, Item):
            stored.append(Item)

    monkeypatch.setattr(app, "table", lambda: FakeTable())
    r = app.handler(event(body={"code": "eval(x)\n"}), None)
    body = json.loads(r["body"])
    assert body["score"] == 80 and len(body["findings"]) == 1
    assert "eval" not in json.dumps(stored)
    assert set(stored[0]) == {"user", "at", "score", "count", "ttl"}


# ---- hardening -------------------------------------------------------------------------
import base64
import hashlib
import re


def test_csp_has_no_unsafe_inline_and_matches_the_page_hashes():
    csp = app.handler(event("GET", "/"), None)["headers"]["content-security-policy"]
    assert "unsafe-inline" not in csp and "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    for block in re.findall(r"<(?:script|style)>(.*?)</(?:script|style)>", app.PAGE, re.S):
        digest = base64.b64encode(hashlib.sha256(block.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in csp


def test_extra_security_headers():
    h = app.handler(event("GET", "/"), None)["headers"]
    assert h["strict-transport-security"].startswith("max-age=")
    assert h["referrer-policy"] == "no-referrer" and h["cache-control"] == "no-store"


def test_unsupported_methods_are_rejected():
    assert app.handler(event("PUT", "/scan", body={"code": "x=1"}), None)["statusCode"] == 405
    assert app.handler(event("DELETE", "/scan"), None)["statusCode"] == 405
    assert app.handler(event("POST", "/"), None)["statusCode"] == 405


def test_non_string_code_is_rejected():
    assert app.handler(event(body={"code": 123}), None)["statusCode"] == 400
    assert app.handler(event(body={"code": ["a"]}), None)["statusCode"] == 400


def test_missing_body_is_rejected():
    assert app.handler(event(body=None), None)["statusCode"] == 400


def test_base64_body_is_decoded(monkeypatch):
    class FakeTable:
        def put_item(self, Item):
            pass

    monkeypatch.setattr(app, "table", lambda: FakeTable())
    e = event(body={"code": "eval(x)\n"})
    e["body"] = base64.b64encode(e["body"].encode()).decode()
    e["isBase64Encoded"] = True
    assert json.loads(app.handler(e, None)["body"])["score"] == 80


def test_history_failure_does_not_hide_the_result(monkeypatch):
    class BrokenTable:
        def put_item(self, Item):
            raise RuntimeError("dynamodb down")

    monkeypatch.setattr(app, "table", lambda: BrokenTable())
    r = app.handler(event(body={"code": "eval(x)\n"}), None)
    assert r["statusCode"] == 200 and json.loads(r["body"])["score"] == 80


def test_unexpected_error_returns_generic_500(monkeypatch):
    def boom(_):
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr(app, "scan", boom)
    r = app.handler(event(body={"code": "x=1"}), None)
    assert r["statusCode"] == 500 and "secret internal detail" not in r["body"]
