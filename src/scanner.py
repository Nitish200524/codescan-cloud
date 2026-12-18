"""Rule-based static analysis (SAST) for Python source, built on the ast module.

scan(code) parses the code and returns a list of findings sorted by line:
    {title, cwe, severity, fix, line, code}
It raises SyntaxError for code that is not valid Python. There is no data-flow
analysis: a rule fires on the shape of a call or assignment, not on where a
value came from.
"""
import ast
import re

# rule key -> (title, CWE, severity, fix suggestion)
R = {
    'sql': ('SQL Injection', 'CWE-89', 'High', 'Use parameterised queries: cur.execute("... WHERE id=%s", (uid,))'),
    'cmd': ('Command Injection', 'CWE-78', 'High', 'Pass a list of arguments to subprocess.run and drop shell=True.'),
    'eval': ('Code Injection', 'CWE-95', 'High', 'Avoid eval/exec. Use ast.literal_eval for data.'),
    'pickle': ('Unsafe Deserialization', 'CWE-502', 'High', 'Use JSON for untrusted data.'),
    'yaml': ('Unsafe YAML Load', 'CWE-502', 'Medium', 'Use yaml.safe_load.'),
    'path': ('Possible Path Traversal', 'CWE-22', 'Medium', 'Resolve the path and check it stays inside an allowed folder.'),
    'hash': ('Weak Hash', 'CWE-327', 'Medium', 'Use SHA-256, or bcrypt/argon2 for passwords.'),
    'tls': ('TLS Verification Disabled', 'CWE-295', 'High', 'Remove verify=False and keep certificate checks on.'),
    'debug': ('Debug Mode Enabled', 'CWE-489', 'Medium', 'Turn debug off outside local development.'),
    'secret': ('Hardcoded Secret', 'CWE-798', 'High', 'Load it from environment variables or AWS Secrets Manager.'),
    'random': ('Insecure Randomness', 'CWE-330', 'Medium', 'Use the secrets module for tokens, passwords and keys.'),
    'xss': ('Possible Cross-Site Scripting', 'CWE-79', 'Medium', 'Let the template engine escape the value. Avoid Markup() and render_template_string() on dynamic input.'),
    'jwt': ('JWT Signature Not Verified', 'CWE-347', 'High', 'Always verify the signature and pin the algorithms, e.g. jwt.decode(t, key, algorithms=["HS256"]).'),
    'tmp': ('Insecure Temporary File', 'CWE-377', 'Medium', 'Use tempfile.mkstemp() or NamedTemporaryFile().'),
    'perm': ('Overly Permissive File Mode', 'CWE-732', 'Medium', 'Do not make files world-writable. Use 0o600 or 0o644.'),
    'ssrf': ('Possible Server-Side Request Forgery', 'CWE-918', 'Medium', 'Validate the URL against an allow-list of hosts before requesting it.'),
}

SECRET_NAME = re.compile(r'passw|secret|token|api_?key', re.I)
# names that look like secrets but hold a location or a label, not the secret itself
NOT_A_SECRET = re.compile(r'(_url|_uri|_endpoint|_path|_file|_name|_header|_type|_field|_key_id|_expiry|_ttl)$', re.I)
RANDOM_SENSITIVE = re.compile(r'token|secret|passw|otp|nonce|salt|session_?id|api_?key', re.I)

SHELL_ALWAYS = {'subprocess.getoutput', 'subprocess.getstatusoutput'}
DESERIALIZE = {
    'pickle.load', 'pickle.loads', '_pickle.load', '_pickle.loads', 'cPickle.load', 'cPickle.loads',
    'marshal.load', 'marshal.loads', 'dill.load', 'dill.loads', 'jsonpickle.decode', 'pandas.read_pickle',
}
RANDOM_FUNCS = {'random.random', 'random.randint', 'random.randrange', 'random.choice', 'random.choices',
                'random.getrandbits', 'random.sample', 'random.randbytes'}
HTTP_CALLS = {f'{m}.{v}' for m in ('requests', 'httpx') for v in ('get', 'post', 'put', 'patch', 'delete', 'head', 'options')}
HTTP_CALLS |= {'urllib.request.urlopen', 'urllib.request.urlretrieve'}
SAFE_LOADERS = ('SafeLoader', 'CSafeLoader')


def import_aliases(tree):
    """Map each local name to the dotted name it was imported as (import x as y, from x import y as z)."""
    aliases = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            for a in n.names:
                aliases[a.asname or a.name] = f'{n.module}.{a.name}'
    return aliases


def is_const(n):
    if isinstance(n, ast.Constant):
        return True
    if isinstance(n, ast.BinOp):
        return is_const(n.left) and is_const(n.right)
    if isinstance(n, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in n.values)
    return False


def str_const(n):
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None


def scan(code):
    tree, out, lines = ast.parse(code), [], code.splitlines()
    aliases = import_aliases(tree)
    seen = set()

    def name(n):
        """Dotted name of a Name/Attribute chain, with import aliases resolved ('' if not a plain chain)."""
        if isinstance(n, ast.Attribute):
            base = name(n.value)
            return f'{base}.{n.attr}' if base else ''
        if isinstance(n, ast.Name):
            return aliases.get(n.id, n.id)
        return ''

    def dynamic(n):
        """A string built at run time (concatenation, %, f-string or .format with a non-constant part)."""
        if isinstance(n, ast.BinOp):
            return not is_const(n)
        if isinstance(n, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in n.values)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'format':
            return any(not isinstance(x, ast.Constant) for x in [*n.args, *[k.value for k in n.keywords]])
        return False

    def add(k, n):
        if (k, n.lineno) in seen:
            return
        seen.add((k, n.lineno))
        title, cwe, sev, fix = R[k]
        shown = '[secret hidden]' if k == 'secret' else lines[n.lineno - 1].strip()[:160]
        out.append(dict(title=title, cwe=cwe, severity=sev, fix=fix, line=n.lineno, code=shown))

    def secret_value(name_, value):
        v = str_const(value)
        return bool(v) and bool(SECRET_NAME.search(name_)) and not NOT_A_SECRET.search(name_)

    # names that were assigned a string built at run time, so a later execute(query) is flagged
    built = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AugAssign)) and dynamic(n.value):
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                if isinstance(t, ast.Name):
                    built.add(t.id)

    for n in ast.walk(tree):
        # ---- assignments and literals -------------------------------------------------
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                tn = name(t)
                if tn and secret_value(tn, n.value):
                    add('secret', n)
                if tn.split('.')[-1] == 'DEBUG' and isinstance(n.value, ast.Constant) and n.value.value is True:
                    add('debug', n)
                if tn.endswith('.debug') and isinstance(n.value, ast.Constant) and n.value.value is True:
                    add('debug', n)
                if tn.endswith('.check_hostname') and isinstance(n.value, ast.Constant) and n.value.value is False:
                    add('tls', n)
                if tn.endswith('.verify_mode') and name(n.value) == 'ssl.CERT_NONE':
                    add('tls', n)
                if RANDOM_SENSITIVE.search(tn) and any(
                    isinstance(c, ast.Call) and name(c.func) in RANDOM_FUNCS for c in ast.walk(n.value)
                ):
                    add('random', n)
        if isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                ks = str_const(k)
                if ks and secret_value(ks, v):
                    add('secret', k)
        if not isinstance(n, ast.Call):
            continue

        # ---- calls --------------------------------------------------------------------
        f = name(n.func)
        a = n.args[0] if n.args else None
        kw = {k.arg: k.value for k in n.keywords if k.arg}
        kwc = {k: getattr(v, 'value', None) if isinstance(v, ast.Constant) else None for k, v in kw.items()}
        var = a is not None and not isinstance(a, ast.Constant)

        for k, v in kw.items():
            if secret_value(k, v):
                add('secret', n)

        if f.endswith(('.execute', '.executemany', '.executescript', '.raw')) and a is not None and (
            dynamic(a) or (isinstance(a, ast.Name) and a.id in built)
        ):
            add('sql', n)
        if (f in ('os.system', 'os.popen') and var) or (f in SHELL_ALWAYS and var) or (
            f.startswith('subprocess.') and kwc.get('shell') is True and var
        ):
            add('cmd', n)
        if f in ('eval', 'exec') and var:
            add('eval', n)
        if f in DESERIALIZE:
            add('pickle', n)
        if f == 'yaml.unsafe_load':
            add('yaml', n)
        if f == 'yaml.load':
            loader = kw.get('Loader') or (n.args[1] if len(n.args) > 1 else None)
            if not (loader is not None and name(loader).endswith(SAFE_LOADERS)):
                add('yaml', n)
        if f in ('open', 'flask.send_file') and dynamic(a):
            add('path', n)
        if f in ('hashlib.md5', 'hashlib.sha1') and kwc.get('usedforsecurity') is not False:
            add('hash', n)
        if f == 'hashlib.new' and (str_const(a) or '').lower() in ('md5', 'sha1') and kwc.get('usedforsecurity') is not False:
            add('hash', n)
        if (kwc.get('verify') is False and f != 'jwt.decode') or f == 'ssl._create_unverified_context':
            add('tls', n)
        if f.endswith('.run') and kwc.get('debug') is True:
            add('debug', n)
        if f in ('flask.render_template_string', 'flask.Markup', 'markupsafe.Markup') and dynamic(a):
            add('xss', n)
        if f in ('jinja2.Environment', 'jinja2.Template') and kwc.get('autoescape') is False:
            add('xss', n)
        if f == 'jwt.decode':
            options_off = any(
                isinstance(v, ast.Dict) and any(isinstance(c, ast.Constant) and c.value is False for c in v.values)
                for v in kw.values()
            )
            none_alg = any(str_const(c) and str_const(c).lower() == 'none' for c in ast.walk(kw['algorithms'])) if 'algorithms' in kw else False
            if kwc.get('verify') is False or options_off or none_alg:
                add('jwt', n)
        if f == 'tempfile.mktemp':
            add('tmp', n)
        if f in ('os.chmod', 'os.mkdir', 'os.makedirs'):
            mode = n.args[1] if len(n.args) > 1 else kw.get('mode')
            if isinstance(mode, ast.Constant) and isinstance(mode.value, int) and mode.value & 0o002:
                add('perm', n)
        if f in HTTP_CALLS and dynamic(a):
            add('ssrf', n)

    return sorted(out, key=lambda x: x['line'])
