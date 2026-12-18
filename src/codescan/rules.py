"""Rule catalog: one entry per kind of problem, shared by every language analyzer.

Each rule has the CWE, a default severity, an OWASP category, a short explanation of HOW the code
breaks (`why`) and the general fix (`fix`). Analyzers add the specifics (variable names, data flow).
"""

SEVERITY_WEIGHT = {'Critical': 30, 'High': 20, 'Medium': 10, 'Low': 3}

OWASP = {
    'A01': 'A01 Broken Access Control', 'A02': 'A02 Cryptographic Failures', 'A03': 'A03 Injection',
    'A04': 'A04 Insecure Design', 'A05': 'A05 Security Misconfiguration', 'A07': 'A07 Identification and Authentication Failures',
    'A08': 'A08 Software and Data Integrity Failures', 'A10': 'A10 Server-Side Request Forgery',
    'LLM01': 'LLM01 Prompt Injection (OWASP LLM Top 10)', 'MEM': 'Memory safety',
}
_CWE_OWASP = {
    'CWE-89': 'A03', 'CWE-78': 'A03', 'CWE-95': 'A03', 'CWE-94': 'A03', 'CWE-79': 'A03', 'CWE-1336': 'A03', 'CWE-943': 'A03',
    'CWE-611': 'A05', 'CWE-22': 'A01', 'CWE-639': 'A01', 'CWE-306': 'A01', 'CWE-352': 'A01', 'CWE-601': 'A01', 'CWE-377': 'A01',
    'CWE-732': 'A01', 'CWE-942': 'A05', 'CWE-489': 'A05', 'CWE-1004': 'A05', 'CWE-614': 'A05', 'CWE-209': 'A04', 'CWE-472': 'A04',
    'CWE-367': 'A04', 'CWE-362': 'A04', 'CWE-840': 'A04', 'CWE-915': 'A08', 'CWE-502': 'A08', 'CWE-347': 'A02', 'CWE-327': 'A02',
    'CWE-328': 'A02', 'CWE-330': 'A02', 'CWE-326': 'A02', 'CWE-208': 'A02', 'CWE-798': 'A07', 'CWE-295': 'A07', 'CWE-918': 'A10',
    'CWE-1427': 'LLM01', 'CWE-120': 'MEM', 'CWE-134': 'MEM', 'CWE-676': 'MEM', 'CWE-1327': 'A05', 'CWE-807': 'A01', 'CWE-434': 'A04',
}


def owasp_for(cwe):
    return OWASP.get(_CWE_OWASP.get(cwe, ''), '')


def _r(title, cwe, sev, why, fix):
    return dict(title=title, cwe=cwe, severity=sev, why=why, fix=fix)


R = {
    'sql': _r('SQL Injection', 'CWE-89', 'Critical',
              'The query text is assembled with string formatting or concatenation, so any value inside it is parsed as SQL. '
              "An attacker sends `1 OR 1=1` (read every row) or `1; DROP TABLE users` instead of a normal value.",
              'Use parameterised queries: cur.execute("... WHERE id=%s", (uid,)). Never build SQL text from values.'),
    'cmd': _r('Command Injection', 'CWE-78', 'High',
              'A shell command is built from a string that includes outside data. Shell metacharacters (`;`, `&&`, `|`, `$()`) '
              'in that data run extra commands as the server user.',
              'Pass a list of arguments to subprocess.run and drop shell=True; validate the value against an allow-list.'),
    'eval': _r('Code Injection', 'CWE-95', 'High',
               'eval/exec run their argument as code. Whoever controls that string can run any code in your process.',
               'Avoid eval/exec. Use ast.literal_eval for data, or a dispatch table of allowed operations.'),
    'pickle': _r('Unsafe Deserialization', 'CWE-502', 'High',
                 'These formats can construct arbitrary objects while loading, so loading attacker-controlled bytes runs attacker code.',
                 'Use JSON (or another data-only format) for untrusted data; never unpickle data you did not produce.'),
    'yaml': _r('Unsafe YAML Load', 'CWE-502', 'Medium',
               'The default/full YAML loader can build arbitrary Python objects, which can run code.',
               'Use yaml.safe_load.'),
    'path': _r('Possible Path Traversal', 'CWE-22', 'Medium',
               'A file path is built from outside data. Inputs such as `../../etc/passwd` (or an absolute path) escape the intended folder.',
               'Resolve the final path and check it stays inside an allowed base folder; or use a fixed file id -> path map.'),
    'hash': _r('Weak Hash', 'CWE-327', 'Medium',
               'MD5 and SHA-1 are broken for security use: collisions can be produced and they are fast to brute-force.',
               'Use SHA-256 or better for integrity, and bcrypt/scrypt/argon2 for passwords.'),
    'tls': _r('TLS Verification Disabled', 'CWE-295', 'High',
              'Turning certificate checks off lets anyone on the network path impersonate the server and read or change the traffic.',
              'Remove verify=False and keep certificate and hostname checks on; pin a CA bundle if you use a private CA.'),
    'debug': _r('Debug Mode Enabled', 'CWE-489', 'Medium',
                'Debug mode can expose an interactive debugger or detailed errors, which often means remote code execution or data leaks.',
                'Turn debug off outside local development (read it from an environment variable).'),
    'secret': _r('Hardcoded Secret', 'CWE-798', 'High',
                 'A secret in source code is copied into every clone, backup, build artifact and log of the repository, and cannot be rotated without a deploy.',
                 'Load it from environment variables or a secrets manager (AWS Secrets Manager), and rotate the exposed value.'),
    'random': _r('Insecure Randomness', 'CWE-330', 'Medium',
                 "The standard random module is predictable: after seeing a few outputs an attacker can predict the next ones, so tokens or passwords made with it can be guessed.",
                 'Use the secrets module (Python), crypto.randomBytes (Node), SecureRandom (Java/Ruby), crypto/rand (Go), random_bytes (PHP).'),
    'xss': _r('Possible Cross-Site Scripting', 'CWE-79', 'Medium',
              'Outside data is written into an HTML page without escaping, so `<script>` in the data runs in other users\' browsers and can steal sessions or act as them.',
              'Let the template engine escape output (autoescape on). Avoid Markup(), innerHTML, v-html and render-from-string on dynamic data.'),
    'ssti': _r('Server-Side Template Injection', 'CWE-1336', 'High',
               'A template is compiled from text that includes outside data, so the attacker writes template code (e.g. `{{ cycler.__init__.__globals__ ... }}`) that runs on the server.',
               'Never build template source from outside data. Pass values as template variables to a fixed template file.'),
    'jwt': _r('JWT Signature Not Verified', 'CWE-347', 'Critical',
              'If the token signature is not checked (or the algorithm "none" is accepted), anyone can forge a token with any user id or role.',
              'Always verify the signature and pin the algorithms, e.g. jwt.decode(t, key, algorithms=["HS256"]).'),
    'tmp': _r('Insecure Temporary File', 'CWE-377', 'Medium',
              'mktemp returns a name without creating the file, so an attacker can create a link or file at that name first (race) and make you overwrite or read it.',
              'Use tempfile.mkstemp() or NamedTemporaryFile(), which create the file atomically.'),
    'perm': _r('Overly Permissive File Mode', 'CWE-732', 'Medium',
               'A world-writable file or directory lets any local user change it.',
               'Use 0o600 for private files and 0o755/0o644 for shared read-only ones.'),
    'ssrf': _r('Possible Server-Side Request Forgery', 'CWE-918', 'High',
               'The server fetches a URL that outside data controls, so an attacker can make it call internal services, cloud metadata (169.254.169.254) or localhost on their behalf.',
               'Validate the URL against an allow-list of hosts, block private/link-local addresses after DNS resolution, and disable redirects.'),
    'redirect': _r('Open Redirect', 'CWE-601', 'Medium',
                   'The user is redirected to a URL taken from the request, so an attacker can send victims from your trusted domain to a phishing site.',
                   'Redirect only to relative paths or to an allow-list of hosts.'),
    'nosql': _r('NoSQL Injection', 'CWE-943', 'High',
                'A query object is built from untyped JSON. The attacker sends an operator object such as {"$ne": null} where a string is expected and matches every document (login bypass, data leak).',
                'Validate the type (require a string) before querying, e.g. with a Pydantic model, or cast with str().'),
    'xxe': _r('XML External Entity (XXE)', 'CWE-611', 'Medium',
              'The XML parser resolves external entities, so a crafted document can read local files or make network requests.',
              'Use defusedxml, or disable entity resolution and DTDs in the parser.'),
    'zipslip': _r('Archive Extraction Path Traversal', 'CWE-22', 'Medium',
                  'Archive members can have names like `../../app/x.py`. extractall writes them outside the target folder (Zip Slip).',
                  'Check every member path stays inside the target folder before extracting; use tarfile\'s filter="data" (Python 3.12+).'),
    'prompt': _r('Prompt Injection', 'CWE-1427', 'Medium',
                 'Outside text is placed into an LLM prompt (especially the system prompt) so the text can override your instructions, leak the prompt or trigger tool calls.',
                 'Keep untrusted text in a clearly delimited user message, never in the system prompt; filter/validate it; and treat model output as untrusted.'),
    'massassign': _r('Mass Assignment', 'CWE-915', 'Medium',
                     'Request fields are copied straight into a model, so a client can set fields you never meant to expose (role, is_admin, balance, owner).',
                     'Copy an explicit allow-list of fields (or use a request schema that only contains them).'),
    'bola': _r('Missing Object-Level Authorization (IDOR)', 'CWE-639', 'High',
               'The handler loads a record by an id from the request but never checks that the record belongs to the logged-in user. '
               'Any authenticated user can read or change anyone else\'s record by changing the id (Broken Object Level Authorization).',
               'Scope the lookup to the caller (filter by owner) or compare record.owner_id with the authenticated user and return 404/403 if they differ.'),
    'noauth': _r('Missing Authentication', 'CWE-306', 'Medium',
                 'A state-changing endpoint has no visible authentication check, so anyone who can reach it can call it.',
                 'Require authentication (a dependency/decorator/middleware) and authorize the action.'),
    'amount': _r('Client-Controlled Amount', 'CWE-472', 'High',
                 'A money/quantity value comes from the request and reaches a payment action without server-side limits. '
                 'The client can send a larger or negative number (refund more than the order total, get credit for nothing).',
                 'Never trust the amount from the client: compute it on the server, or validate 0 < amount <= the server-side maximum.'),
    'race': _r('Check-Then-Act Race Condition', 'CWE-367', 'High',
               'The code checks a state field, then performs a side effect, then updates the state later. '
               'Two requests sent at the same time both pass the check before either updates the state, so the action happens twice (double refund, double spend).',
               'Make the state change atomic: claim it first with a conditional update (compare-and-set) or lock the row inside a transaction, then do the side effect.'),
    'cors': _r('Permissive CORS Policy', 'CWE-942', 'High',
               'Allowing any origin (or reflecting the request Origin) together with credentials lets any website read authenticated responses from your API in the victim\'s browser.',
               'Allow only an explicit list of trusted origins, and never combine a wildcard/reflected origin with credentials.'),
    'cookie': _r('Insecure Cookie Flags', 'CWE-1004', 'Medium',
                 'Without HttpOnly scripts can read the cookie (XSS steals the session); without Secure it is sent over plain HTTP; without SameSite it is sent on cross-site requests (CSRF).',
                 'Set HttpOnly, Secure and SameSite=Lax (or Strict) on session and auth cookies.'),
    'csrf': _r('CSRF Protection Disabled', 'CWE-352', 'Medium',
               'With CSRF protection off, a malicious page can make a logged-in user\'s browser send state-changing requests to your site.',
               'Keep CSRF protection on for cookie-authenticated endpoints, or use header-based tokens plus SameSite cookies.'),
    'timing': _r('Non-Constant-Time Secret Comparison', 'CWE-208', 'Low',
                 'Comparing secrets with == stops at the first different character, so response time leaks how much of a guess was right.',
                 'Compare secrets with hmac.compare_digest (Python), crypto.timingSafeEqual (Node), MessageDigest.isEqual (Java), subtle.ConstantTimeCompare (Go).'),
    'crypto': _r('Weak Cryptography', 'CWE-327', 'High',
                 'ECB mode, DES/3DES/RC4 and old SSL/TLS versions are broken or leak patterns in the data.',
                 'Use AES-GCM (or ChaCha20-Poly1305) with a random nonce, and TLS 1.2+.'),
    'keysize': _r('Weak Key Size', 'CWE-326', 'Medium',
                  'RSA keys under 2048 bits can be factored with modest resources.',
                  'Use RSA 2048+ (3072 preferred) or an elliptic-curve key.'),
    'infoleak': _r('Error Details Exposed to Client', 'CWE-209', 'Low',
                   'Returning exception text or a traceback shows attackers file paths, queries and library versions that help further attacks.',
                   'Log the exception on the server and return a generic message with a request id.'),
    'bindall': _r('Service Bound To All Interfaces', 'CWE-1327', 'Low',
                  'Binding to 0.0.0.0 exposes the service on every network interface, not just localhost.',
                  'Bind to 127.0.0.1 unless you really need external access, and put a firewall or reverse proxy in front.'),
    'memory': _r('Unsafe Memory Operation', 'CWE-120', 'High',
                 'These C functions copy data without checking the destination size, so long input overwrites adjacent memory (buffer overflow) and can lead to code execution.',
                 'Use bounded functions (snprintf, strncpy with explicit termination, strlcpy, fgets) and check lengths.'),
    'fmtstr': _r('Format String Vulnerability', 'CWE-134', 'High',
                 'Outside data is used as the printf format string, so `%x`/`%n` in it read or write memory.',
                 'Use a constant format string: printf("%s", input).'),
    'authzbypass': _r('Access Decided By Client-Supplied Value', 'CWE-807', 'Critical',
                      'A role / privilege flag is read from the request (query string, body, header or cookie) and then used to decide whether the caller is an admin. '
                      'The caller controls that value, so anyone can grant themselves access by sending `?role=admin`.',
                      'Take the identity and role from the server-side session or a verified token (signature checked), never from a field the caller can set.'),
    'upload': _r('Unrestricted File Upload', 'CWE-434', 'High',
                 'An uploaded file is saved without checking its extension / type, and the file name comes from the client. '
                 'An attacker can upload a script (.php, .jsp, .aspx) and run it, overwrite files with `../` in the name, or fill the disk.',
                 'Allow-list extensions and content types, generate the stored name yourself (random id), store outside the web root, limit the size, and never execute uploads.'),
    'price': _r('Client-Controlled Price', 'CWE-472', 'High',
                'The price / total of an order is taken from the request body instead of being looked up on the server, so the buyer decides what to pay '
                '(price 0.01, negative quantity, large discount).',
                'Receive only the product id and a validated quantity (1..max); read the price from your database and compute the total on the server.'),
    'unsafeapi': _r('Dangerous API Use', 'CWE-676', 'Medium',
                    'This API is known to be hard to use safely.', 'Use the safer alternative described in the finding.'),
}
