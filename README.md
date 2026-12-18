# CodeScan Cloud

A serverless static application security testing (SAST) web app for Python code, built with AWS SAM.
Paste or upload Python code and get a score out of 100 and a list of findings. Each finding has a severity,
a CWE id, the offending line and a fix suggestion. Analysis uses Python's `ast` module, so it reads the code's
structure instead of grepping text.

![Scan results](docs/screenshot-results.png)

The screenshot is [examples/vulnerable.py](examples/vulnerable.py), a deliberately insecure sample, scanned in the UI.

## What it detects
Rules live in [src/scanner.py](src/scanner.py).

| Rule | CWE | Severity |
|---|---|---|
| SQL injection (`execute`/`executemany`/`raw` with a built string) | CWE-89 | High |
| Command injection (`os.system`, `os.popen`, `subprocess.*` with `shell=True`, `subprocess.getoutput`) | CWE-78 | High |
| Code injection (`eval`/`exec` on non-literal input) | CWE-95 | High |
| Unsafe deserialization (`pickle`, `marshal`, `dill`, `jsonpickle`, `pandas.read_pickle`) | CWE-502 | High |
| Unsafe YAML load (`yaml.load` without a safe loader, `yaml.unsafe_load`) | CWE-502 | Medium |
| Possible path traversal (`open` / `flask.send_file` with a built path) | CWE-22 | Medium |
| Weak hash (`hashlib.md5`, `hashlib.sha1`, `hashlib.new("md5")`) | CWE-327 | Medium |
| TLS verification disabled (`verify=False`, `ssl._create_unverified_context`, `check_hostname = False`, `CERT_NONE`) | CWE-295 | High |
| Debug mode (`.run(debug=True)`, `DEBUG = True`, `app.debug = True`) | CWE-489 | Medium |
| Hardcoded secret (string assigned to a name like password/secret/token/api_key, also keyword arguments and dict keys) | CWE-798 | High |
| Insecure randomness (`random.*` assigned to a token, secret, password, nonce, salt or similar) | CWE-330 | Medium |
| Possible XSS (`render_template_string` / `Markup` on a built string, Jinja `autoescape=False`) | CWE-79 | Medium |
| JWT signature not verified (`verify=False`, `verify_signature: False`, `algorithms=["none"]`) | CWE-347 | High |
| Insecure temporary file (`tempfile.mktemp`) | CWE-377 | Medium |
| World-writable file mode (`os.chmod`, `os.mkdir`, `os.makedirs`) | CWE-732 | Medium |
| Possible SSRF (`requests`/`httpx`/`urllib` call with a built URL) | CWE-918 | Medium |

Details of how it matches:
- **Import aliases are resolved**, so `from hashlib import md5` and `import pickle as pk` are caught like the plain forms.
- Strings count as "built at run time" only when part of them is not a constant (`"a" + "b"` and an f-string with no placeholders are fine).
- Names ending in `_url`, `_path`, `_name` and similar are not treated as secrets. Secret values are never echoed back (`[secret hidden]`).
- One finding per rule per line.

Score = 100 minus 20 per High finding and 10 per Medium finding, floored at 0. At most 100 findings are returned.

## Try it locally (no AWS needed)
```
python local_server.py
```
Open http://localhost:8000 and paste code, or upload [examples/vulnerable.py](examples/vulnerable.py).
[local_server.py](local_server.py) runs the same Lambda handler with scan history kept in memory. It is for local use only.

## Architecture
```mermaid
flowchart LR
    B[Browser] -->|HTTPS| A[API Gateway HTTP API<br/>throttled 5 rps, burst 10]
    A -->|GET /| L[Lambda, Python 3.12<br/>src/app.py + src/scanner.py]
    A -->|GET and POST /scan| L
    L -->|put + query<br/>score, count, TTL only| D[(DynamoDB<br/>Scans, TTL 30 days)]
    L -.->|logs, 30 day retention| C[CloudWatch Logs]
    C -.-> M[Error and throttle alarms]
```

- **API Gateway HTTP API** has two routes, `/` (the page) and `/scan`, with a default throttle of 5 requests/s and a burst of 10.
- **Lambda** ([src/app.py](src/app.py)) serves the single-page UI from [src/index.html](src/index.html) and handles scans. The function runs on arm64.
- **Scanner** ([src/scanner.py](src/scanner.py)) parses the code with `ast` and walks the tree. Syntax errors return HTTP 400.
- **DynamoDB** table `Scans` (on-demand billing, key `user` + `at`) stores only the score, finding count and a TTL timestamp (30 days).
  Submitted code is never stored.
- **CloudWatch**: the function's log group keeps logs for 30 days, and two alarms fire on Lambda errors and throttles (they have no notification target configured).

## Security measures
- **Least-privilege IAM**: the function can only `dynamodb:PutItem` and `dynamodb:Query` on the one table.
- **Input limits**: code over 100 KB (measured in bytes) is rejected with 413, as are request bodies over 200 KB. `code` must be a string.
  Only `GET` and `POST` are accepted on `/scan` and only `GET` on `/`.
- **Strict CSP without `unsafe-inline`**: `default-src 'none'`, with the page's own inline script and style allowed by SHA-256 hash
  (computed from [src/index.html](src/index.html) at startup). Plus `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'none'`, `X-Frame-Options`,
  `X-Content-Type-Options`, `Referrer-Policy`, `Strict-Transport-Security`, `Permissions-Policy`, COOP/CORP and `Cache-Control: no-store`.
- **DOM-safe rendering**: results are written with `textContent`, never `innerHTML`.
- **No code stored**: only the score and count are saved. If the history write fails, the scan result is still returned.
- **Generic errors**: unexpected failures are logged to CloudWatch and the client only sees "Internal error".
- **Throttling** at the API Gateway stage.
- **CI security lint**: [bandit](https://bandit.readthedocs.io/) runs on this project's own code in CI.

## Tests and CI
```
pip install -r requirements-dev.txt
python -m pytest
```
- [tests/test_scanner.py](tests/test_scanner.py): one test per original rule, a safe-code case and a syntax-error case.
- [tests/test_scanner_extended.py](tests/test_scanner_extended.py): import aliases, the newer rules and false-positive handling.
- [tests/test_app.py](tests/test_app.py): the handler (security headers and CSP hashes, input limits, methods, base64 bodies, no code stored, error handling) with DynamoDB mocked.

[GitHub Actions](.github/workflows/ci.yml) runs the tests, bandit and `sam validate --lint`. Dependabot is enabled for actions and pip.

## Deploy
1. Create an AWS account and set a billing budget alert.
2. In IAM, create a user for deploying (not root) and an access key.
3. Install the AWS CLI, AWS SAM CLI and Python 3.12.
4. `aws configure` (region: ap-south-1)
5. In this folder: `sam build` then `sam deploy --guided`
   Stack name: codescan. Accept defaults, but answer **y** to "has no authentication. Is this okay?"
6. Open the `Url` printed at the end.

Remove everything: `sam delete`

## Limits
Python only, rule-based, no data-flow analysis: a rule fires on the shape of the code, not on where a value came from, so it can
miss real issues and flag safe code. No login: history is tied to a random browser ID. Submitted code is not stored.
