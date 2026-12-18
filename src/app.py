"""Lambda handler for CodeScan Cloud: serves the UI, scans code and returns recent scan history."""
import base64
import hashlib
import json
import os
import pathlib
import re
import time
import traceback
import uuid

from scanner import scan

PAGE = pathlib.Path(__file__).with_name('index.html').read_text(encoding='utf-8')
MAX_CODE_BYTES = 100_000          # the advertised 100 KB limit, measured in bytes
MAX_BODY_BYTES = 200_000          # reject absurd request bodies before parsing JSON
HISTORY_TTL_DAYS = 30
CLIENT_ID = re.compile(r'[0-9a-f-]{36}')


def _hash_of(block):
    return "'sha256-" + base64.b64encode(hashlib.sha256(block.encode('utf-8')).digest()).decode() + "'"


def _csp(page):
    """Content-Security-Policy with no 'unsafe-inline': the page's own inline script and style are allowed by hash."""
    scripts = ' '.join(_hash_of(b) for b in re.findall(r'<script>(.*?)</script>', page, re.S))
    styles = ' '.join(_hash_of(b) for b in re.findall(r'<style>(.*?)</style>', page, re.S))
    return (f"default-src 'none'; script-src {scripts}; style-src {styles}; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


SECURITY_HEADERS = {
    'content-security-policy': _csp(PAGE),
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'strict-transport-security': 'max-age=63072000; includeSubDomains',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
    'cache-control': 'no-store',
}


def table():
    import boto3
    return boto3.resource('dynamodb').Table(os.environ['TABLE'])


def history(user):
    """The 10 most recent scans for this browser id, newest first."""
    from boto3.dynamodb.conditions import Key
    return table().query(KeyConditionExpression=Key('user').eq(user), ScanIndexForward=False, Limit=10)['Items']


def reply(status, body, kind='application/json', extra=None):
    return {
        'statusCode': status,
        'body': body if kind == 'text/html' else json.dumps(body, default=int),
        'headers': {'content-type': kind, **SECURITY_HEADERS, **(extra or {})},
    }


def handler(event, _):
    try:
        return route(event)
    except Exception:
        traceback.print_exc()   # goes to CloudWatch; the client only sees a generic message
        return reply(500, {'error': 'Internal error'})


def route(event):
    method, path = event['requestContext']['http']['method'], event['rawPath']
    if path == '/':
        if method != 'GET':
            return reply(405, {'error': 'Method not allowed'}, extra={'allow': 'GET'})
        return reply(200, PAGE, 'text/html')
    if method not in ('GET', 'POST'):
        return reply(405, {'error': 'Method not allowed'}, extra={'allow': 'GET, POST'})

    user = (event.get('headers') or {}).get('x-client-id', '')
    if not CLIENT_ID.fullmatch(user):
        return reply(400, {'error': 'Bad client id'})

    if method == 'GET':
        return reply(200, history(user))

    raw = event.get('body') or ''
    if event.get('isBase64Encoded'):
        raw = base64.b64decode(raw).decode('utf-8', 'replace')
    if len(raw.encode('utf-8')) > MAX_BODY_BYTES:
        return reply(413, {'error': 'File too large (100 KB max)'})
    try:
        code = json.loads(raw)['code']
        if not isinstance(code, str):
            raise TypeError('code must be a string')
        if len(code.encode('utf-8')) > MAX_CODE_BYTES:
            return reply(413, {'error': 'File too large (100 KB max)'})
        findings = scan(code)[:100]
    except (SyntaxError, ValueError, KeyError, TypeError, RecursionError, MemoryError):
        return reply(400, {'error': 'Could not parse that as Python code'})

    score = max(0, 100 - sum(20 if f['severity'] == 'High' else 10 for f in findings))
    now = int(time.time())
    try:   # history is best-effort: a storage problem must not hide the scan result
        table().put_item(Item={'user': user, 'at': f'{now}-{uuid.uuid4().hex[:6]}', 'score': score,
                               'count': len(findings), 'ttl': now + HISTORY_TTL_DAYS * 86400})
    except Exception:
        traceback.print_exc()
    return reply(200, {'score': score, 'findings': findings})
