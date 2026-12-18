# CodeScan Cloud
Python SAST web app on API Gateway, Lambda and DynamoDB (AWS SAM).

Paste or upload Python code and get a score out of 100 plus a list of findings. Each finding has a severity, a CWE id, the offending line and a fix suggestion.

## What it detects
Rules live in [src/scanner.py](src/scanner.py) and use Python's `ast` module.

| Rule | CWE | Severity |
|---|---|---|
| SQL injection (`execute` with built/dynamic strings) | CWE-89 | High |
| Command injection (`os.system`, `os.popen`, `subprocess.*` with `shell=True`) | CWE-78 | High |
| Code injection (`eval`/`exec` on non-literal input) | CWE-95 | High |
| Unsafe deserialization (`pickle.load(s)`) | CWE-502 | High |
| Unsafe YAML load (`yaml.load` without `SafeLoader`) | CWE-502 | Medium |
| Possible path traversal (`open` with a dynamic path) | CWE-22 | Medium |
| Weak hash (`hashlib.md5`, `hashlib.sha1`) | CWE-327 | Medium |
| TLS verification disabled (`verify=False`) | CWE-295 | High |
| Debug mode (`.run(debug=True)`) | CWE-489 | Medium |
| Hardcoded secret (assignment to a name like password/secret/token/api_key) | CWE-798 | High |

Score = 100 minus 20 per High finding and 10 per other finding, floored at 0.

## Architecture
```
Browser ──HTTPS──> API Gateway (HTTP API, throttled) ──> Lambda (Python 3.12) ──> DynamoDB
                    GET /      serve the HTML page         src/app.py            scan history
                    GET /scan  last 10 scans for client    src/scanner.py        (TTL 30 days)
                    POST /scan scan the submitted code
```

- **API Gateway HTTP API** has two routes (`/` and `/scan`) and a default throttle of 5 requests/s with a burst of 10.
- **Lambda** ([src/app.py](src/app.py)) serves the single-page UI from [src/index.html](src/index.html) and handles scans. It rejects input over 100 KB (measured in bytes) and bad client ids, and adds `x-content-type-options`, `x-frame-options: DENY` and a Content-Security-Policy header to responses.
- **Scanner** ([src/scanner.py](src/scanner.py)) parses the code with `ast` and walks the tree. Syntax errors return HTTP 400. At most 100 findings are returned.
- **DynamoDB** table `Scans` (on-demand billing, key `user` + `at`) stores only the score, finding count and a TTL timestamp (30 days). Submitted code is never stored. Hardcoded secret values are masked in findings.
- **IAM**: the function's policy allows only `dynamodb:PutItem` and `dynamodb:Query` on that one table.
- **UI** is vanilla HTML/JS. Results are rendered with `textContent`, never `innerHTML`. History is keyed by a random id kept in the browser's `localStorage`; there is no login.

## Tests
```
pip install -r requirements-dev.txt
python -m pytest
```
[tests/test_scanner.py](tests/test_scanner.py) has a test per rule, a safe-code case and a syntax-error case. [tests/test_app.py](tests/test_app.py) covers the handler (headers, input limit, no code stored) with DynamoDB mocked.

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the tests and `sam validate --lint`.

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
Python only, rule-based, no data-flow analysis. No login: history is tied to a random browser ID. Submitted code is not stored.
