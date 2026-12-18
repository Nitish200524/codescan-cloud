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
