"""Run CodeScan on your own machine, no AWS needed: python local_server.py

Serves the same Lambda handler (src/app.py) over http://localhost:8000 and keeps scan history in memory,
so there is no DynamoDB, no boto3 and no credentials involved. History is lost when you stop the server.
On top of the Lambda routes it offers, for local use only:
  GET  /examples    the sample files in ./examples
  GET  /ai/status   which AI providers are usable (local Ollama, or API keys found in .env / the environment)
  POST /ai          ask a model to comment on the findings of the files you send (optional)
It adds no TLS and no throttling, and binds to 127.0.0.1 only.
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'src'))
import app  # noqa: E402
from codescan import llm, scan_files  # noqa: E402
from codescan.langs import SUPPORTED, detect_language  # noqa: E402

llm.load_env()
EXAMPLES = Path(__file__).parent / 'examples'

HISTORY = {}


class MemoryTable:
    def put_item(self, Item):
        HISTORY.setdefault(Item['user'], []).append(Item)


app.table = lambda: MemoryTable()
app.history = lambda user: sorted(HISTORY.get(user, []), key=lambda i: i['at'], reverse=True)[:10]


def examples():
    out = []
    for f in sorted(EXAMPLES.glob('*')):
        if f.is_file() and f.stat().st_size < 60_000:
            code = f.read_text(encoding='utf-8', errors='replace')
            out.append({'name': f.name, 'language': detect_language(f.name, code), 'code': code})
    return out


def ai_review(raw):
    """Re-scan the files here (the browser cannot inject findings into the prompt), then let the model comment."""
    p = json.loads(raw)
    files = [{'name': str(f.get('name', ''))[:120], 'code': f['code'][:100_000]} for f in p['files'][:app.MAX_FILES]]
    res = scan_files(files, p.get('language') if p.get('language') in SUPPORTED else None)
    llm.review(res, {f['name']: f['code'] for f in files}, p.get('provider') or None, p.get('model') or None, bool(p.get('allow_remote')))
    notes = [{'file': f.get('file', ''), 'rule': f['rule'], 'line': f['line'], 'ai': f['ai']} for f in res['findings'] if f.get('ai')]
    return {'ai': res.get('ai', {}), 'annotations': notes, 'observations': res.get('ai_observations', [])}


class Handler(BaseHTTPRequestHandler):
    def _extra(self, path, body):
        """Local-only routes. Returns (status, json-able) or None when the path is not one of them."""
        if path == '/examples' and self.command == 'GET':
            return 200, examples()
        if path == '/ai/status' and self.command == 'GET':
            return 200, llm.status()
        if path == '/ai' and self.command == 'POST':
            try:
                return 200, ai_review(body or '')
            except PermissionError as e:
                return 403, {'error': str(e)}
            except (ValueError, KeyError, TypeError, AttributeError):
                return 400, {'error': 'Could not read that request'}
            except Exception as e:  # network / model problems: say what happened, never crash the server
                return 502, {'error': 'AI request failed: ' + str(e)[:200]}
        return None

    def _serve(self):
        length = int(self.headers.get('content-length') or 0)
        body = self.rfile.read(length).decode('utf-8') if length else None
        extra = self._extra(self.path.split('?')[0], body)
        if extra is not None:
            res = {'statusCode': extra[0], 'body': json.dumps(extra[1]), 'headers': {'content-type': 'application/json', **app.SECURITY_HEADERS}}
        else:
            res = None
        event = {
            'requestContext': {'http': {'method': self.command}},
            'rawPath': self.path.split('?')[0],
            'headers': {k.lower(): v for k, v in self.headers.items()},
            'body': body,
        }
        res = res or app.handler(event, None)
        data = res['body'].encode('utf-8')
        self.send_response(res['statusCode'])
        for k, v in res['headers'].items():
            self.send_header(k, v)
        self.send_header('content-length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _serve

    def log_message(self, fmt, *args):
        print(time.strftime('%H:%M:%S'), self.command, self.path, args[1] if len(args) > 1 else '')


if __name__ == '__main__':
    print('CodeScan (local) on http://localhost:8000  (Ctrl+C to stop)')
    ThreadingHTTPServer(('127.0.0.1', 8000), Handler).serve_forever()
