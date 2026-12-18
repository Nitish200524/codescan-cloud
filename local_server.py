"""Run CodeScan Cloud on your own machine without AWS: python local_server.py

Serves the same Lambda handler (src/app.py) over http://localhost:8000 and keeps scan
history in memory, so there is no DynamoDB, no boto3 and no credentials involved.
History is lost when you stop the server. For local use only: it adds no TLS and no throttling.
"""
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'src'))
import app  # noqa: E402

HISTORY = {}


class MemoryTable:
    def put_item(self, Item):
        HISTORY.setdefault(Item['user'], []).append(Item)


app.table = lambda: MemoryTable()
app.history = lambda user: sorted(HISTORY.get(user, []), key=lambda i: i['at'], reverse=True)[:10]


class Handler(BaseHTTPRequestHandler):
    def _serve(self):
        length = int(self.headers.get('content-length') or 0)
        body = self.rfile.read(length).decode('utf-8') if length else None
        event = {
            'requestContext': {'http': {'method': self.command}},
            'rawPath': self.path.split('?')[0],
            'headers': {k.lower(): v for k, v in self.headers.items()},
            'body': body,
        }
        res = app.handler(event, None)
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
    print('CodeScan Cloud (local) on http://localhost:8000  (Ctrl+C to stop)')
    ThreadingHTTPServer(('127.0.0.1', 8000), Handler).serve_forever()
