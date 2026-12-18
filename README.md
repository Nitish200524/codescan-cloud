# CodeScan

A code reviewer that runs on your own machine. It reads Python, JavaScript, TypeScript, Java, Go, PHP, Ruby, C#, C and C++, follows
untrusted input from where it enters to where it does damage, and checks the logic around it: who is allowed to call this,
whose record is this, can the amount be changed, can it run twice. Every finding shows the line, why it breaks *here*, the path the
data took, and suggested replacement code. An optional AI layer (a local model through Ollama, or an API key you supply) adds a second
opinion on each finding. The same engine can also be deployed to AWS (optional, see [Run it in the cloud](#run-it-in-the-cloud-optional)).

![Findings for a refund endpoint](docs/screenshot-refund.png)

The sample is [examples/refund_api.py](examples/refund_api.py): a refund endpoint that looks fine and has three logic flaws no
"dangerous function" rule can see.

## Run it locally

Needs Python 3.10 or newer. The scanner uses only the standard library, so there is nothing to install.

```
git clone https://github.com/Nitish200524/codescan-cloud
cd codescan-cloud
python local_server.py          # then open http://localhost:8000
```

Pick an example from the drop-down (or paste code, or drop up to 20 files on the page) and press **Scan**. Results can be exported as Markdown, JSON or SARIF.

Command line, for scripts and CI:

```
python scan.py path/to/file_or_folder
python scan.py src/ --format sarif > codescan.sarif   # for GitHub code scanning; also json and markdown
python scan.py . --fail-on high                       # exit code 1 if a High (or worse) finding exists
python scan.py app.py --ai ollama                     # add AI comments (see below)
```

## What it finds

41 rule categories, grouped by what they need:

| Kind | Examples | How it is found |
|---|---|---|
| Injection | SQL, OS command, `eval`, deserialization (pickle, `ObjectInputStream`, `BinaryFormatter`, `unserialize`, `Marshal`), path traversal, SSRF, open redirect, XSS, template injection, NoSQL operator injection, XXE, prompt injection into LLM calls | **Data flow**: a value from the request has to reach the dangerous call. Sanitisers (`int()`, `shlex.quote`, `secure_filename`, `html.escape`, ...) remove only the risks they protect against. |
| Access control and business logic | Missing ownership check (IDOR / BOLA), client-controlled amount and price, role/admin flag trusted from the request, unrestricted file upload, check-then-act race (double refund, double redeem), unlocked shared variable (double spend), unauthenticated reads and writes by id, mass assignment | **Handler analysis**: for each request handler, what is loaded by a client-supplied id, who is the caller, what is compared, what is validated, what is atomic. |
| Configuration and crypto | CORS `*` with credentials, cookies without HttpOnly/Secure, CSRF off, debug on, TLS verification off, weak hashes (MD5/SHA-1), ECB/DES, short RSA keys, predictable random for tokens, timing-unsafe secret comparison, JWT without signature check, hardcoded secrets (and key formats such as AWS/GitHub/Slack/Stripe keys) | Patterns on code with comments and string contents removed. |
| Memory safety (C/C++) | `gets`, `strcpy`/`strcat`/`sprintf`, `scanf("%s")`, format-string bugs, `mktemp` | Patterns, plus a small cross-function trace: data read with `fgets`/`read`/`scanf` that is passed into a function which `strcpy`s it into a smaller array. |

Each finding carries a CWE, an OWASP Top 10 category, a severity, a **confidence** and a fix:

- **high**: a user-controlled value visibly reaches the sink, or the logic gap is shown in the handler.
- **medium**: the pattern is dangerous but no user input was traced to it (for example a SQL string built with `+` from a variable the scanner cannot trace). Check where the value comes from.
- **low**: a lead for a human (for example "an authenticated handler loads a record by id, but nothing shows the record is user-owned").

The score is 100 minus 30/20/10/3 per Critical/High/Medium/Low finding (a low-confidence finding counts half), floored at 0. It is a quick summary, not a risk rating.

## How it works

1. **Parse.** Python is parsed into a syntax tree with the standard `ast` module. The other languages go through a small lexer that removes comments
   and string contents (so `"eval(x)"` in a string or a comment cannot trigger a rule), keeps interpolated expressions (`${x}`, `#{x}`, `$"{x}"`, `"$x"`)
   visible as string building, and joins lines into statements.
2. **Follow the data.** Each function is walked statement by statement. Request parameters, `request.*`, `$_GET`, `argv`, LLM replies and similar are *sources*;
   a value that flows through assignments, string building and calls to other functions in the same file carries its path with it
   (the "How the data gets there" box in the UI). Python also tracks helper functions across calls and return values.
3. **Check the logic.** For every handler the analyzer asks the questions above and compares against what the code actually does,
   for example whether any statement compares the loaded record's owner to the authenticated user, whether the amount is compared with a server-side value,
   whether the state change is a single conditional update.
4. **Suggest a fix.** The suggestion is generated from the flagged code where possible (for instance an f-string query is rewritten with placeholders) and otherwise is a
   template for that language and framework. Treat it as a starting point and read it before pasting.

What is deliberately **not** there: whole-program analysis across files, type information, framework configuration (middleware order, route tables defined elsewhere),
and runtime behaviour. Code that leans on those can hide flaws from it, or make it ask for checks that exist somewhere it cannot see.

## Optional AI review

The static engine decides what is a finding. The model only comments on it: is it real, how would it be exploited, a corrected snippet. It may also list a
few extra things worth a look, shown separately as unverified. **The model can never remove a finding or change a severity or the score.**

Why that rule exists: in a first try that sent only five lines of code per finding, a 7B local model (`qwen2.5:7b-instruct`) called all three real flaws in
[examples/refund_api.py](examples/refund_api.py) "likely false positives". After the prompt was changed to include the whole surrounding function, the same
model confirmed all three with correct exploit descriptions. Small models are inconsistent on logic flaws, so their opinion is advice only.

| Provider | Set up | Where your code goes |
|---|---|---|
| Ollama (default) | [Install Ollama](https://ollama.com), then `ollama pull qwen2.5-coder:7b` (or use a model you already have) | Stays on your computer |
| OpenAI or any OpenAI-compatible server | `OPENAI_API_KEY` in `.env`; `CODESCAN_OPENAI_BASE_URL` for LM Studio, vLLM, Groq and others | Sent to that service |
| Anthropic | `ANTHROPIC_API_KEY` in `.env` | Sent to Anthropic |

Copy [.env.example](.env.example) to `.env` for the settings (`.env` is git-ignored). Tick **AI review** in the page, or pass `--ai ollama` on the command line.
Remote providers run only after you tick "send my code to this remote API" (or pass `--allow-remote`). Code is sent to the model as untrusted data, the reply must be JSON,
the verdict is checked against an allow-list, and text is length-limited before it reaches the page. At most 10 findings are reviewed per request.

## How accurate is it?

Four labelled sets live in [benchmark/](benchmark/). A line ending in `VULN: rule` must be reported with that rule on that line; any other finding is a false positive.
Only medium and high confidence findings count. Reproduce with `python benchmark/eval.py` `python benchmark/eval.py --holdout`, `--reported` and `--folder variants`.

| Set | Cases (expected findings) | Found | False positives |
|---|---|---|---|
| Regression corpus (`benchmark/cases`, Python 28, JS 21, Java 12, Go 9, PHP 12, Ruby 14, C# 10, C 6) | 112 | 112 | 0 |
| Held-out set (`benchmark/holdout`), **first run** before any fix | 39 | 35 | 3 |
| Same held-out set after I fixed what it exposed (now 40: one real finding it had not been labelled with) | 40 | 40 | 0 |
| **Ten simple samples a user reported** (`benchmark/reported`: IDOR, SQLi, role trust, upload, race, mass assignment, price, strcpy, SSRF, JWT), first run | 14 labelled findings in 10 files | 4 of 10 files fully found, 2 partly (PHP: only path traversal; Ruby: missing auth but not the privilege angle), 4 missed | 0 (the safe parameterised-SQL sample stayed quiet) |
| Same ten after I fixed what they exposed | 14 | 14 | 0 |
| Variants of those classes in other languages/frameworks (`benchmark/variants`), written after the fixes, **first run** | 25 | 23 | 2 |
| Same variants after fixing | 25 | 25 | 0 |

Read these numbers with care. I wrote both sets myself, next to the rules; the regression corpus was used to tune them, and the held-out set stopped being independent the moment I fixed its misses.
The ten reported samples were a real failure: the first scan fully found 4 of 10 (SQL injection, SSRF, JWT, C `strcpy`), half of the PHP and Ruby cases, and missed
the rest, because the logic checks only fired on narrow shapes (a payment verb, a logged-in user, a route annotation). The cause and fix are in the commit history. The honest figure for new code is the first held-out run: 35 of 39 expected findings (recall 0.90) and 3 false positives (precision 0.92), on 39 cases I thought of.
That says nothing about how it behaves on a large real project, and the tests only keep the same cases from regressing (`tests/test_benchmark.py`).
The claim I can make is narrower: it catches the flaw classes above in the shapes covered here, and it explains each finding well enough that you can judge it quickly.

## Run it in the cloud (optional)

The same code runs as an AWS Lambda behind API Gateway, with scan history in DynamoDB. The cloud version has the static scanner and the page only: the AI layer and example
files exist in the local server, because API keys should not live in a public function. Cost is pay-per-request (Lambda, API Gateway and DynamoDB have free tiers); set a billing alert first.

```mermaid
flowchart LR
    B[Browser] -->|HTTPS| A[API Gateway HTTP API<br/>throttled 5 rps, burst 10]
    A -->|GET /, GET and POST /scan| L[Lambda, Python 3.12, arm64<br/>src/app.py + src/codescan/]
    L -->|score, count, TTL only| D[(DynamoDB<br/>TTL 30 days)]
    L -.-> C[CloudWatch Logs + error / throttle alarms]
```

Steps, exactly:

1. Create an AWS account. In *Billing*, create a budget alert (for example 5 USD).
2. In IAM create a deployer user (not the root user) with permission to create CloudFormation stacks, Lambda, API Gateway, DynamoDB, IAM roles and CloudWatch resources, and an access key for it.
3. Install Python 3.12, the [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) and the [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html).
4. `aws configure` and enter the access key, secret and a region (the CI uses `ap-south-1`).
5. In this folder: `sam validate --lint`, then `sam build`, then `sam deploy --guided`.
   Stack name: `codescan`. Accept the defaults, and answer **y** to "has no authentication. Is this okay?" (see the warning below).
6. Open the `Url` printed under *Outputs*.
7. To remove everything and stop all charges: `sam delete`.

Warning: the API has **no login**. Anyone who has the URL can use it, limited only by the throttle (5 requests per second, burst 10). Do not deploy it with anything you are not willing to expose,
or add an authorizer to the API in [template.yaml](template.yaml) first. Submitted code is never stored; only the score, finding count and a 30 day expiry are.

Cloud hardening already in the template: least-privilege IAM (`PutItem` and `Query` on one table), 30-day log retention, alarms on errors and throttles (no notification target is configured; add an SNS topic if you want emails),
a Content-Security-Policy without `unsafe-inline` (the page's script and style are allowed by hash), standard security headers, byte limits on input (100 KB per file, 20 files, 650 KB body), generic error messages, and the page writes results with `textContent`, never `innerHTML`.

## Project layout

```
src/codescan/     the engine
  pyanalyzer.py   Python: syntax tree, data flow, handler logic checks
  generic.py      the other languages: lexer output, statements, data flow, handler logic checks
  specs.py        per-language knowledge as data: sources, sinks, sanitisers, framework patterns, fix templates
  lexer.py        comment / string masking
  rules.py        rule catalog (title, CWE, severity, explanation)
  fixes.py        generated fix snippets for Python
  llm.py          optional AI layer (Ollama, OpenAI-compatible, Anthropic) using urllib only
  report.py, cli.py, engine.py, langs.py, finding.py
src/app.py        the Lambda handler (also used by the local server)
src/index.html    the page
local_server.py   local server: the handler plus /examples and the AI routes
examples/         sample vulnerable files in each language
benchmark/        labelled corpus, held-out set and the evaluation script
tests/            pytest suite
template.yaml     AWS SAM template
```

To add a framework or library for one of the non-Python languages, add its patterns to [src/codescan/specs.py](src/codescan/specs.py) and a labelled case to `benchmark/cases`.

## Tests and CI

```
pip install -r requirements-dev.txt
python -m pytest
```

The suite covers the Python data flow (aliases, helper functions, sanitisers, false-positive cases), the handler logic checks, each language, comment/string masking, the CLI, the Lambda handler
(headers, limits, error handling), the AI layer against a fake local model server, and the two benchmark sets as regression guards.
[GitHub Actions](.github/workflows/ci.yml) runs the tests, [bandit](https://bandit.readthedocs.io/) on this project's own code and `sam validate --lint`.

## Limits

- It is a reviewer's assistant, not a proof of safety. "No findings" means these checks found nothing.
- No flow between files, no types, no framework configuration. A check enforced by middleware or a base class in another file looks missing to it.
- Python is the most precise (real syntax tree); the other languages use a lighter statement-level analysis and are less precise.
- Dependencies (known-vulnerable packages) and infrastructure files are not scanned.
- Fix snippets are templates built from the flagged code; always review them.
