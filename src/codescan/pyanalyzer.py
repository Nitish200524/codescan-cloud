"""Python analyzer: AST + taint tracking + access-control / business-logic checks.

How it works
1. Parse the file and collect imports, functions, and Pydantic-style models.
2. Every function is analysed with a small data-flow engine ("taint tracking"): values that come from the
   HTTP request (or an LLM, stdin, argv) are tracked through assignments, string building, containers and calls
   to other functions in the same file, until they reach a dangerous call (a "sink") such as a SQL execute.
   Sanitisers (int(), shlex.quote, secure_filename, ...) remove the taint for the kinds of sink they protect.
3. For web handlers a second pass checks logic that data flow alone cannot see: missing ownership checks
   (IDOR), client-controlled amounts, check-then-act races, missing authentication.
4. Rules that need no data flow (weak hashes, disabled TLS, hardcoded secrets, CORS, cookies, ...) run on the same walk.

There is no whole-program analysis: calls into other files and dynamic features (getattr, eval'd names) are not followed,
so unknown calls are treated as passing taint through (the conservative choice for security).
"""
import ast
import re

from . import fixes
from .finding import make

INJECTION = frozenset({'sql', 'cmd', 'eval', 'pickle', 'yaml', 'path', 'ssrf', 'xss', 'ssti', 'redirect', 'nosql',
                       'xxe', 'prompt', 'zipslip', 'massassign'})
ALL = frozenset(INJECTION | {'amount'})
MAX_STEPS = 6


class Taint:
    """Where a value came from. `clean` = sink rules this value is already safe for."""
    __slots__ = ('steps', 'clean', 'pidx', 'untyped', 'numeric', 'model', 'bounded')

    def __init__(self, steps, clean=frozenset(), pidx=None, untyped=False, numeric=False, model=None, bounded=False):
        self.steps, self.clean, self.pidx = tuple(steps)[:MAX_STEPS], clean, pidx
        self.untyped, self.numeric, self.model, self.bounded = untyped, numeric, model, bounded

    def step(self, line, note):
        if self.steps and self.steps[-1] == (line, note):
            return self
        return Taint(self.steps + ((line, note),), self.clean, self.pidx, self.untyped, self.numeric, self.model, self.bounded)

    def cleaned(self, rules):
        return Taint(self.steps, self.clean | frozenset(rules), self.pidx, self.untyped, self.numeric, self.model, self.bounded)


# ---- vocabulary -------------------------------------------------------------------------------------
SECRET_NAME = re.compile(r'passw|secret|token|api_?key', re.I)
NOT_A_SECRET = re.compile(r'(_url|_uri|_endpoint|_path|_file|_name|_header|_type|_field|_key_id|_expiry|_ttl|_expires?)$', re.I)
RANDOM_SENSITIVE = re.compile(r'token|secret|passw|otp|nonce|salt|session_?id|api_?key|reset_?code|verification', re.I)
TIMING_NAME = re.compile(r'(token|secret|signature|hmac|digest|api_?key|password_?hash|csrf|otp)', re.I)
SHELL_ALWAYS = {'subprocess.getoutput', 'subprocess.getstatusoutput', 'commands.getoutput'}
DESERIALIZE = {'pickle.load', 'pickle.loads', '_pickle.load', '_pickle.loads', 'cPickle.load', 'cPickle.loads',
               'marshal.load', 'marshal.loads', 'dill.load', 'dill.loads', 'jsonpickle.decode', 'pandas.read_pickle',
               'shelve.open', 'torch.load'}
RANDOM_FUNCS = {'random.random', 'random.randint', 'random.randrange', 'random.choice', 'random.choices',
                'random.getrandbits', 'random.sample', 'random.randbytes'}
HTTP_CALLS = {f'{m}.{v}' for m in ('requests', 'httpx', 'aiohttp') for v in ('get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request')}
HTTP_CALLS |= {'urllib.request.urlopen', 'urllib.request.urlretrieve', 'urllib.request.Request', 'urlopen', 'session.get', 'session.post'}
REQ_ROOTS = ('request', 'flask.request', 'self.request')
REQ_TYPES = {'Request', 'HttpRequest', 'WSGIRequest', 'Starlette'}
SKIP_PARAM_TYPES = REQ_TYPES | {'Response', 'BackgroundTasks', 'WebSocket', 'Session', 'AsyncSession', 'Database', 'Depends'}
NUMERIC_TYPES = {'int', 'float', 'bool', 'UUID', 'Decimal', 'conint', 'confloat', 'PositiveInt', 'PositiveFloat', 'NonNegativeInt',
                 'condecimal', 'date', 'datetime', 'PydanticObjectId', 'ObjectId'}
LLM_CALLS = re.compile(r'(chat\.completions\.create|completions\.create|messages\.create|generate_content|ollama\.(chat|generate)|'
                       r'\.invoke$|\.predict$|ChatCompletion\.create|responses\.create|llm\.(complete|chat|invoke|predict))$')
HTTP_VERBS = {'get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'route', 'api_view', 'websocket', 'api_route'}
MUTATING = {'POST', 'PUT', 'PATCH', 'DELETE'}
MONEY_VERBS = re.compile(r'(credit|debit|refund|charge|transfer|payout|pay\b|deposit|withdraw|capture(?:_?payment|_?charge)?\b|settle|reimburse|add_funds|'
                         r'add_balance|topup|top_up|award|grant_credit|issue_credit|send_money|add_points)', re.I)
MONEY_NAMES = re.compile(r'(amount|price|total|balance|fee|cost|refund|credit|discount|points)', re.I)
LOAD_ATTR = re.compile(r'^(find_by_id|get_by_id|findById|getById|find_one|find_one_or_none|get_object_or_404|get_or_404|first_or_404|'
                       r'get_object|fetch_one|retrieve|find_unique|findUnique|find_first|get_one)$')
LOAD_BASES = ('objects', 'query', 'session', 'db', 'collection')
OWNER_ATTRS = {'user_id', 'owner', 'owner_id', 'user', 'customer_id', 'customer', 'created_by', 'author', 'author_id', 'account_id',
               'tenant_id', 'org_id', 'member', 'userid', 'uid', 'buyer', 'buyer_id', 'seller_id', 'creator', 'creator_id', 'username', 'email'}
ADMIN_ATTRS = {'is_admin', 'is_staff', 'is_superuser', 'role', 'roles', 'scopes', 'permissions', 'is_superadmin'}
AUTH_NAME = re.compile(r'(auth|current_user|get_user|verify|token|jwt|login|require|principal|identity|session|permission|authorize|claims|oauth)', re.I)
AUTH_DECORATOR = re.compile(r'(login_required|jwt_required|permission_required|requires_auth|auth_required|authenticated|require_login|'
                            r'token_required|admin_required|roles_required|has_permission|user_passes_test|protected|requires_|verify_jwt|auth\b)', re.I)
USER_PARAMS = {'user', 'current_user', 'current', 'me', 'principal', 'account', 'identity', 'claims', 'token_data', 'auth', 'authed_user'}
PUBLIC_FUNC = re.compile(r'(login|logout|register|signup|sign_up|signin|token|health|ping|webhook|callback|public|static|index|root|'
                         r'forgot|reset_password|verify_email|oauth|status|docs|openapi)', re.I)
STATE_ATTRS = {'status', 'state', 'balance', 'stock', 'quantity', 'used', 'redeemed', 'claimed', 'refunded', 'paid', 'is_paid',
               'is_used', 'remaining', 'credits', 'available', 'approved', 'processed', 'shipped', 'delivered', 'cancelled'}
ATOMIC_MARK = re.compile(r'(find_one_and_update|findOneAndUpdate|update_one|update_many|select_for_update|transaction|atomic|lock|Lock|'
                         r'FOR UPDATE|with_for_update|\$inc|\$set|compare_and_swap|cas\b|rowcount|modified_count|matched_count|'
                         r'redis\.set\(.*nx|\.incr\(|\.decr\(|F\()')
SIDE_EFFECT = re.compile(MONEY_VERBS.pattern[:-1] + r'|send|notify|ship|fulfil|dispatch|release|issue|grant|redeem|publish|enqueue|email)', re.I)

SANITIZERS = {
    'int': ALL, 'float': ALL, 'bool': ALL, 'len': ALL, 'ord': ALL, 'abs': ALL, 'round': ALL, 'id': ALL, 'hash': ALL,
    'uuid.UUID': ALL, 'UUID': ALL, 'decimal.Decimal': ALL, 'Decimal': ALL, 'PydanticObjectId': ALL, 'ObjectId': ALL,
    'bson.ObjectId': ALL, 'beanie.PydanticObjectId': ALL, 'isinstance': ALL, 'ipaddress.ip_address': ALL,
    'shlex.quote': {'cmd'}, 'pipes.quote': {'cmd'},
    'html.escape': {'xss', 'ssti', 'prompt'}, 'markupsafe.escape': {'xss'}, 'escape': {'xss'}, 'flask.escape': {'xss'},
    'bleach.clean': {'xss'}, 'django.utils.html.escape': {'xss'},
    'os.path.basename': {'path', 'zipslip'}, 'werkzeug.utils.secure_filename': {'path', 'zipslip'}, 'secure_filename': {'path', 'zipslip'},
    'urllib.parse.quote': {'path', 'xss', 'redirect', 'ssrf'}, 'quote': {'path', 'xss', 'redirect'},
    're.escape': {'sql', 'cmd'}, 'json.dumps': {'cmd', 'path'},
}
STR_CTORS = {'str', 'repr', 'format'}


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


def bool_const(n):
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, bool) else None


def short(src, n=70):
    src = ' '.join(src.split())
    return src if len(src) <= n else src[:n - 3] + '...'


class Summary:
    def __init__(self):
        self.ret = set()        # parameter indexes whose taint reaches the return value
        self.ret_taint = None   # a real (non-parameter) taint the function returns
        self.sinks = []         # (pidx, rule, line, detail, confidence, steps_inside)


class Analyzer:
    def __init__(self, code, language='python'):
        self.code = code
        self.lines = code.splitlines()
        self.tree = ast.parse(code)
        self.language = language
        self.findings = []
        self.seen = {}
        self.aliases = self._import_aliases()
        self.funcs = {}
        self.models = {}
        self.has_flask = any('flask' in v for v in self.aliases.values()) or 'flask' in code[:2000].lower()
        self.summaries = {}
        self.pass_no = 0
        self._collect()

    # ---- setup ---------------------------------------------------------------------------------
    def _import_aliases(self):
        aliases = {}
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.asname:
                        aliases[a.asname] = a.name
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                for a in n.names:
                    aliases[a.asname or a.name] = f'{n.module}.{a.name}'
        return aliases

    def _collect(self):
        for n in ast.walk(self.tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.funcs.setdefault(n.name, n)
            elif isinstance(n, ast.ClassDef):
                fields = {}
                for b in n.body:
                    if isinstance(b, ast.AnnAssign) and isinstance(b.target, ast.Name):
                        fields[b.target.id] = self._field_info(b.annotation, b.value)
                if fields:
                    self.models[n.name] = fields

    def _field_info(self, ann, default):
        base = self._ann_name(ann)
        numeric = base in NUMERIC_TYPES
        text = ast.dump(ann) + (ast.dump(default) if default is not None else '')
        bounded = bool(re.search(r"'(le|lt)'", text)) or base in ('NonNegativeInt',) and False
        return {'numeric': numeric, 'bounded': bounded}

    def _ann_name(self, ann):
        if ann is None:
            return None
        if isinstance(ann, ast.Subscript):
            outer = self.rawname(ann.value).split('.')[-1]
            if outer in ('Optional', 'Annotated', 'List', 'list', 'Union', 'Sequence'):
                sl = ann.slice
                inner = sl.elts[0] if isinstance(sl, ast.Tuple) and sl.elts else sl
                return self._ann_name(inner)
            return outer
        return self.rawname(ann).split('.')[-1] or (ann.value if isinstance(ann, ast.Constant) and isinstance(ann.value, str) else None)

    # ---- names -----------------------------------------------------------------------------------
    def rawname(self, n):
        if isinstance(n, ast.Attribute):
            b = self.rawname(n.value)
            return f'{b}.{n.attr}' if b else ''
        if isinstance(n, ast.Name):
            return n.id
        return ''

    def name(self, n):
        """Dotted name with import aliases resolved ('' if the node is not a plain Name/Attribute chain)."""
        if isinstance(n, ast.Attribute):
            b = self.name(n.value)
            return f'{b}.{n.attr}' if b else ''
        if isinstance(n, ast.Name):
            return self.aliases.get(n.id, n.id)
        return ''

    def dynamic(self, n):
        if isinstance(n, ast.BinOp):
            return not is_const(n)
        if isinstance(n, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in n.values)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'format':
            return any(not isinstance(x, ast.Constant) for x in [*n.args, *[k.value for k in n.keywords]])
        return False

    def src(self, n):
        try:
            return ast.unparse(n)
        except Exception:
            return ''

    # ---- run -------------------------------------------------------------------------------------
    def run(self):
        for self.pass_no in range(3):
            last = self.pass_no == 2
            self.report = last
            for fn in [n for n in ast.walk(self.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
                try:
                    FuncAnalysis(self, fn).run()
                except RecursionError:
                    continue
                except Exception:  # nosec B112 - analysis must survive odd input
                    continue
            try:
                FuncAnalysis(self, None).run()
            except Exception:  # nosec B110 - analysis must survive odd input
                pass
        return sorted(self.findings, key=lambda f: (f['line'], f['rule']))

    def emit(self, rule, line, *, detail='', trace=(), confidence='high', severity=None, fixed_code=None, title=None):
        if not self.report:
            return
        rank = {'low': 0, 'medium': 1, 'high': 2}
        old = self.seen.get((rule, line))
        if old is not None and rank[self.findings[old]['confidence']] >= rank[confidence]:
            return
        f = make(rule, line, self.lines, detail=detail, trace=trace, confidence=confidence, severity=severity,
                 fixed_code=fixed_code, language=self.language, title=title)
        if old is None:
            self.seen[(rule, line)] = len(self.findings)
            self.findings.append(f)
        else:
            self.findings[old] = f


class FuncAnalysis:
    """Taint analysis of one function body (or of the module's top-level statements when fn is None)."""

    def __init__(self, a, fn):
        self.a, self.fn = a, fn
        self.env = {}
        self.params = []
        self.is_handler = False
        self.method = 'GET'
        self.principals = set()
        self.has_auth = False
        self.request_names = {'request'}
        self.loads, self.money_calls, self.side_effects = [], [], []
        self.returns = []
        self.summary = Summary()
        self.cur_assign = None
        self.cur_stmt = None
        self.flask_route = False
        self.built = set()

    # ---- setup -------------------------------------------------------------------------------------
    def setup(self):
        fn = self.fn
        a = self.a
        self.detect_handler()
        args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
        defaults = [None] * (len(fn.args.posonlyargs + fn.args.args) - len(fn.args.defaults)) + list(fn.args.defaults) + list(fn.args.kw_defaults)
        is_method = args and args[0].arg in ('self', 'cls')
        for i, (arg, default) in enumerate(zip(args, defaults)):
            if is_method and i == 0:
                continue
            idx = i - (1 if is_method else 0)
            ann = a._ann_name(arg.annotation)
            dcall = a.name(default.func) if isinstance(default, ast.Call) else ''
            if ann in REQ_TYPES or arg.arg == 'request' and ann is None:
                self.request_names.add(arg.arg)
                continue
            if dcall.endswith('Depends') or dcall.endswith('Security'):
                dep = a.name(default.args[0]) if default.args else ''
                if AUTH_NAME.search(dep) or arg.arg in USER_PARAMS:
                    self.principals.add(arg.arg)
                    self.has_auth = True
                continue
            if ann in SKIP_PARAM_TYPES:
                continue
            if arg.arg in USER_PARAMS and self.is_handler and ann not in NUMERIC_TYPES and ann not in a.models and ann in (None, 'User', 'dict', 'Dict'):
                self.principals.add(arg.arg)
                self.has_auth = True
                continue
            steps = ((arg.lineno, f"HTTP parameter `{arg.arg}`" + (f" (type {ann})" if ann else '')),)
            if self.is_handler:
                t = Taint(steps, untyped=ann is None, model=ann if ann in a.models else None)
                if ann in NUMERIC_TYPES:
                    t = Taint(steps, clean=INJECTION, numeric=True)
                self.env[arg.arg] = t
            else:
                self.env[arg.arg] = Taint(((arg.lineno, f'parameter `{arg.arg}`'),), pidx=idx)

    def detect_handler(self):
        fn, a = self.fn, self.a
        for d in fn.decorator_list:
            target = d.func if isinstance(d, ast.Call) else d
            raw = a.rawname(target)
            last = raw.split('.')[-1]
            if AUTH_DECORATOR.search(raw):
                self.has_auth = True
                self.principals |= {'current_user', 'request.user', 'g.user'}
            if last in HTTP_VERBS and ('.' in raw or last == 'api_view'):
                self.is_handler = True
                if last in ('get', 'post', 'put', 'patch', 'delete', 'head', 'options'):
                    self.method = last.upper()
                elif isinstance(d, ast.Call):
                    for kw in d.keywords:
                        if kw.arg == 'methods' and isinstance(kw.value, (ast.List, ast.Tuple)):
                            ms = [str_const(e) for e in kw.value.elts if str_const(e)]
                            self.method = ms[0].upper() if ms else 'GET'
                    if last == 'api_view' and d.args and isinstance(d.args[0], (ast.List, ast.Tuple)):
                        ms = [str_const(e) for e in d.args[0].elts if str_const(e)]
                        self.method = ms[0].upper() if ms else 'GET'
                if last == 'route' and a.has_flask:
                    self.flask_route = True
        first = fn.args.args[0].arg if fn.args.args else ''
        if not self.is_handler and first == 'request' and not fn.name.startswith('_'):
            self.is_handler = True
            self.method = 'POST' if re.match(r'(create|update|delete|post|put|patch|add|remove|edit|save|submit|refund|pay)', fn.name) else 'GET'
        if not self.is_handler and len(fn.args.args) > 1 and fn.args.args[0].arg == 'self' and fn.args.args[1].arg == 'request' \
                and fn.name in ('get', 'post', 'put', 'patch', 'delete'):
            self.is_handler = True
            self.method = fn.name.upper()

    # ---- driver ------------------------------------------------------------------------------------
    def run(self):
        a = self.a
        if self.fn is not None:
            self.setup()
            self.visit_body(self.fn.body)
        else:
            self.visit_body([s for s in a.tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))])
            for cls in [s for s in a.tree.body if isinstance(s, ast.ClassDef)]:
                self.visit_body([s for s in cls.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))])
            return
        # store the summary for the next pass
        a.summaries[self.fn.name] = self.summary
        if self.is_handler and a.report:
            self.logic_checks()

    # ---- statements --------------------------------------------------------------------------------
    def visit_body(self, body):
        for s in body:
            self.visit_stmt(s)

    def header_exprs(self, s):
        if isinstance(s, (ast.If, ast.While)):
            return [s.test]
        if isinstance(s, (ast.For, ast.AsyncFor)):
            return [s.iter]
        if isinstance(s, (ast.With, ast.AsyncWith)):
            return [i.context_expr for i in s.items]
        if isinstance(s, ast.Try) or isinstance(s, ast.FunctionDef) or isinstance(s, ast.AsyncFunctionDef) or isinstance(s, ast.ClassDef):
            return []
        if isinstance(s, ast.Match):
            return [s.subject]
        return [s]

    def visit_stmt(self, s):
        self.cur_stmt = s
        self.cur_assign = s if isinstance(s, ast.Assign) else None
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        # sinks and lexical rules in the statement header
        for e in self.header_exprs(s):
            for n in ast.walk(e):
                if isinstance(n, ast.Lambda):
                    continue
                self.visit_node(n)
        # data flow
        self.track_built(s)
        if isinstance(s, ast.Assign):
            self.cur_assign = s
            t = self.taint(s.value)
            for tgt in s.targets:
                self.bind(tgt, t, s)
            self.cur_assign = None
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            self.bind(s.target, self.taint(s.value), s)
        elif isinstance(s, ast.AugAssign):
            t = self.taint(s.value) or self.taint(s.target)
            self.bind(s.target, t, s, aug=True)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self.bind(s.target, self.taint(s.iter), s)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for it in s.items:
                if it.optional_vars is not None:
                    self.bind(it.optional_vars, self.taint(it.context_expr), s)
        elif isinstance(s, ast.Return) and s.value is not None:
            self.on_return(s)
        elif isinstance(s, ast.ExceptHandler):
            pass
        # nested bodies, in source order
        for field in ('body', 'orelse', 'finalbody'):
            sub = getattr(s, field, None)
            if isinstance(sub, list) and not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.visit_body(sub)
        if isinstance(s, ast.Try):
            for h in s.handlers:
                self.on_except(h)
                self.visit_body(h.body)
        if isinstance(s, ast.Match):
            for case in s.cases:
                self.visit_body(case.body)

    def track_built(self, s):
        """Remember names that hold a string assembled at run time (for the 'built SQL' fallback)."""
        a = self.a
        if isinstance(s, ast.Assign) and a.dynamic(s.value):
            for t in s.targets:
                if isinstance(t, ast.Name):
                    self.built.add(t.id)
        elif isinstance(s, ast.AnnAssign) and s.value is not None and isinstance(s.target, ast.Name) and a.dynamic(s.value):
            self.built.add(s.target.id)
        elif isinstance(s, ast.AugAssign) and isinstance(s.target, ast.Name) and isinstance(s.op, ast.Add) and not is_const(s.value):
            self.built.add(s.target.id)
        elif isinstance(s, ast.Assign) and isinstance(s.value, ast.Name) and s.value.id in self.built:
            for t in s.targets:
                if isinstance(t, ast.Name):
                    self.built.add(t.id)

    def bind(self, target, t, stmt, aug=False):
        names = []
        if isinstance(target, ast.Name):
            names = [target.id]
        elif isinstance(target, (ast.Tuple, ast.List)):
            names = [e.id for e in target.elts if isinstance(e, ast.Name)]
        elif isinstance(target, ast.Attribute):
            names = [self.a.rawname(target)]
        elif isinstance(target, ast.Subscript):
            names = [self.a.rawname(target.value)] if aug is False and t is not None else []
        for nm in names:
            if not nm:
                continue
            if t is None:
                if not aug:
                    self.env.pop(nm, None)
                continue
            note = f'assigned to `{nm}`: {short(self.a.src(stmt.value)) if hasattr(stmt, "value") and stmt.value is not None else ""}'
            self.env[nm] = t.step(stmt.lineno, note)

    # ---- expression taint --------------------------------------------------------------------------
    def taint(self, n, depth=0):
        if n is None or depth > 40:
            return None
        a = self.a
        if isinstance(n, ast.Constant):
            return None
        if isinstance(n, ast.Name):
            if n.id in self.request_names:
                return None
            return self.env.get(n.id)
        if isinstance(n, ast.Attribute):
            chain = a.rawname(n)
            if chain in self.env:
                return self.env[chain]
            src = self.request_source(chain, n)
            if src:
                return src
            base = self.taint(n.value, depth + 1)
            if base is not None and base.model and base.model in a.models:
                info = a.models[base.model].get(n.attr)
                if info and info['numeric']:
                    return Taint(base.steps, clean=INJECTION, pidx=base.pidx, numeric=True, model=base.model, bounded=info['bounded'])
                if info:
                    return Taint(base.steps, pidx=base.pidx, model=base.model)
            return base
        if isinstance(n, ast.Subscript):
            chain = a.rawname(n.value)
            src = self.request_source(chain, n.value)
            if src:
                return src
            return self.taint(n.value, depth + 1)
        if isinstance(n, ast.Call):
            return self.call_taint(n, depth)
        if isinstance(n, ast.BinOp):
            return self.merge(self.taint(n.left, depth + 1), self.taint(n.right, depth + 1))
        if isinstance(n, ast.BoolOp):
            return self.merge(*[self.taint(v, depth + 1) for v in n.values])
        if isinstance(n, ast.JoinedStr):
            return self.merge(*[self.taint(v.value, depth + 1) for v in n.values if isinstance(v, ast.FormattedValue)])
        if isinstance(n, ast.IfExp):
            return self.merge(self.taint(n.body, depth + 1), self.taint(n.orelse, depth + 1))
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            return self.merge(*[self.taint(e, depth + 1) for e in n.elts])
        if isinstance(n, ast.Dict):
            return self.merge(*[self.taint(v, depth + 1) for v in n.values], *[self.taint(k, depth + 1) for k in n.keys if k is not None])
        if isinstance(n, (ast.Await, ast.Starred)):
            return self.taint(n.value, depth + 1)
        if isinstance(n, ast.FormattedValue):
            return self.taint(n.value, depth + 1)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self.comp_taint(n, n.elt, depth)
        if isinstance(n, ast.DictComp):
            return self.comp_taint(n, n.value, depth)
        if isinstance(n, ast.NamedExpr):
            return self.taint(n.value, depth + 1)
        return None

    def comp_taint(self, n, elt, depth):
        saved = dict(self.env)
        try:
            for g in n.generators:
                t = self.taint(g.iter, depth + 1)
                if t is not None:
                    for nm in ast.walk(g.target):
                        if isinstance(nm, ast.Name):
                            self.env[nm.id] = t
            return self.taint(elt, depth + 1)
        finally:
            self.env = saved

    @staticmethod
    def merge(*ts):
        real = [t for t in ts if t is not None]
        if not real:
            return None
        # prefer a taint that is not already cleaned, and a real (non-parameter) source
        real.sort(key=lambda t: (len(t.clean), t.pidx is not None))
        return real[0]

    def request_source(self, chain, node):
        root = chain.split('.')[0]
        norm = chain
        if norm.startswith('flask.request'):
            norm = norm[len('flask.'):]
        if root in self.request_names or norm.startswith('request.') or norm.startswith('self.request.'):
            if norm.count('.') >= 1 or root in self.request_names:
                rest = norm.split('.', 1)[1] if '.' in norm else ''
                if rest.split('.')[0] in ('user', 'method', 'path', 'url', 'META') and rest.split('.')[0] != 'META':
                    return None
                untyped = bool(re.match(r'(json|get_json|body|data|get_data|stream)', rest))
                return Taint(((node.lineno, f'`{short(chain, 40)}` (user-controlled request data)'),), untyped=untyped)
        if chain in ('sys.argv', 'sys.stdin'):
            return Taint(((node.lineno, f'`{chain}` (command-line / stdin input)'),))
        return None

    def call_taint(self, n, depth):
        a = self.a
        f = a.name(n.func)
        raw = a.rawname(n.func)
        line = n.lineno
        # sources
        if f in ('input', 'raw_input'):
            return Taint(((line, '`input()` (user-controlled input)'),))
        if LLM_CALLS.search(raw) or LLM_CALLS.search(f):
            return Taint(((line, f'`{short(raw, 40)}()` (LLM output is untrusted text)'),), untyped=True)
        if f in ('request.get_json', 'flask.request.get_json', 'request.get_data', 'flask.request.get_data') or raw.endswith('request.get_json'):
            return Taint(((line, f'`{raw}()` (user-controlled request body)'),), untyped=True)
        # a record read from the database is server-side data, not the request (the id used to find it is checked separately)
        if LOAD_ATTR.match(raw.split('.')[-1]) or raw.split('.')[-1] in ('first', 'one', 'one_or_none', 'scalar_one_or_none', 'fetchone', 'fetchall'):
            return None
        # sanitisers
        san = SANITIZERS.get(f) or SANITIZERS.get(raw)
        arg_ts = [self.taint(x, depth + 1) for x in n.args] + [self.taint(k.value, depth + 1) for k in n.keywords]
        base_t = self.taint(n.func.value, depth + 1) if isinstance(n.func, ast.Attribute) else None
        if san is not None:
            t = self.merge(*arg_ts)
            return t.cleaned(san) if t is not None else None
        # calls to functions defined in this file
        local = self.local_func(n)
        if local is not None:
            s = a.summaries.get(local)
            if s is not None:
                outs = []
                for i in s.ret:
                    if i < len(n.args):
                        t = self.taint(n.args[i], depth + 1)
                        if t is not None:
                            outs.append(t.step(line, f'passed through `{local}()` and returned'))
                if s.ret_taint is not None:
                    outs.append(s.ret_taint)
                return self.merge(*outs)
        if f in STR_CTORS or raw.split('.')[-1] in ('strip', 'lower', 'upper', 'format', 'join', 'replace', 'encode', 'decode', 'split', 'get', 'title', 'lstrip', 'rstrip'):
            return self.merge(base_t, *arg_ts)
        # unknown call: conservatively pass taint from receiver and arguments through
        return self.merge(base_t, *arg_ts)

    def local_func(self, n):
        raw = self.a.rawname(n.func)
        if not raw:
            return None
        last = raw.split('.')[-1]
        if '.' in raw and raw.split('.')[0] not in ('self', 'cls'):
            return None
        return last if last in self.a.funcs and last != (self.fn.name if self.fn else None) else None

    # ---- sinks and rules ---------------------------------------------------------------------------
    def hit(self, rule, node, t, detail, confidence='high', fixed=None, severity=None, line=None, legacy=True):
        """A sink was reached with taint t. A parameter-only taint is remembered for callers (see call summaries); when the value is
        built at run time it is also reported as a medium-confidence hint, because nothing proves the callers pass trusted data."""
        line = line or node.lineno
        if t is not None and t.pidx is not None:
            self.summary.sinks.append((t.pidx, rule, line, detail, confidence, t.steps))
            if legacy and confidence == 'high':
                self.a.emit(rule, line, confidence='medium', fixed_code=fixed, severity=severity,
                            detail=detail.split('.')[0] + '. The value is a parameter of this function, so it is only safe if every caller passes trusted data.',
                            trace=list(t.steps) + [(line, f'reaches the dangerous call: {short(self.a.src(node), 80)}')])
            return
        trace = list(t.steps) if t is not None else []
        if t is not None:
            trace.append((line, f'reaches the dangerous call: {short(self.a.src(node), 80)}'))
        self.a.emit(rule, line, detail=detail, trace=trace, confidence=confidence, fixed_code=fixed, severity=severity)

    def visit_node(self, n):
        if isinstance(n, ast.Call):
            self.visit_call(n)
        elif isinstance(n, ast.Compare):
            self.visit_compare(n)
        elif isinstance(n, (ast.Assign, ast.AnnAssign)) or isinstance(n, ast.stmt) and hasattr(n, 'value') and isinstance(n, (ast.Assign, ast.AnnAssign)):
            pass
        if isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                ks = str_const(k)
                if ks and SECRET_NAME.search(ks) and not NOT_A_SECRET.search(ks) and str_const(v):
                    self.a.emit('secret', k.lineno, detail=f'The key "{ks}" holds a literal value.', fixed_code=fixes.py_secret(ks))
        if isinstance(n, ast.Attribute):
            r = self.a.name(n)
            if r.endswith(('MODE_ECB',)):
                self.a.emit('crypto', n.lineno, detail='ECB mode encrypts equal blocks to equal ciphertext, leaking structure.',
                            fixed_code='from Crypto.Cipher import AES\ncipher = AES.new(key, AES.MODE_GCM)  # random nonce, authenticated')
            if r.endswith(('PROTOCOL_SSLv2', 'PROTOCOL_SSLv3', 'PROTOCOL_TLSv1', 'PROTOCOL_TLSv1_1')):
                self.a.emit('crypto', n.lineno, detail=f'{r.split(".")[-1]} is a deprecated, vulnerable protocol version.',
                            fixed_code='ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\nctx.minimum_version = ssl.TLSVersion.TLSv1_2')
        # statement-level lexical rules (handled once per statement)
        if n is self.cur_stmt:
            self.visit_assign_rules(n)

    def visit_assign_rules(self, s):
        a = self.a
        if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None:
            targets = s.targets if isinstance(s, ast.Assign) else [s.target]
            for t in targets:
                tn = a.rawname(t)
                if not tn:
                    continue
                last = tn.split('.')[-1]
                sc = str_const(s.value)
                if sc and SECRET_NAME.search(last) and not NOT_A_SECRET.search(last):
                    a.emit('secret', s.lineno, detail=f'`{last}` is assigned a literal string.', fixed_code=fixes.py_secret(last))
                if last == 'DEBUG' and bool_const(s.value) is True or tn.endswith('.debug') and bool_const(s.value) is True:
                    a.emit('debug', s.lineno, detail='Debug is switched on in code.', fixed_code=f"{tn} = os.environ.get('DEBUG', '') == '1'")
                if tn.endswith('.check_hostname') and bool_const(s.value) is False:
                    a.emit('tls', s.lineno, detail='Hostname checking is turned off.', fixed_code=f'{tn} = True')
                if tn.endswith('.verify_mode') and a.name(s.value) == 'ssl.CERT_NONE':
                    a.emit('tls', s.lineno, detail='Certificate verification is turned off (CERT_NONE).', fixed_code=f'{tn} = ssl.CERT_REQUIRED')
                if last in ('SESSION_COOKIE_SECURE', 'CSRF_COOKIE_SECURE', 'SESSION_COOKIE_HTTPONLY', 'CSRF_COOKIE_HTTPONLY') and bool_const(s.value) is False:
                    a.emit('cookie', s.lineno, detail=f'{last} is set to False.', fixed_code=f'{last} = True')
                if last in ('WTF_CSRF_ENABLED', 'CSRF_ENABLED') and bool_const(s.value) is False:
                    a.emit('csrf', s.lineno, detail=f'{last} = False turns CSRF checks off for every form.', fixed_code=f'{last} = True')
                if RANDOM_SENSITIVE.search(last) and any(isinstance(c, ast.Call) and a.name(c.func) in RANDOM_FUNCS for c in ast.walk(s.value)):
                    a.emit('random', s.lineno, detail=f'`{last}` is generated with the predictable `random` module.',
                           fixed_code=fixes.py_random(last, s.value, a))
        if isinstance(s, ast.Subscript):
            pass
        # app.config['SESSION_COOKIE_SECURE'] = False
        if isinstance(s, ast.Assign):
            for t in s.targets:
                key = str_const(t.slice) if isinstance(t, ast.Subscript) else None
                if key and SECRET_NAME.search(key) and not NOT_A_SECRET.search(key) and str_const(s.value):
                    a.emit('secret', s.lineno, detail=f'The key "{key}" is assigned a literal value.', fixed_code=fixes.py_secret(key))
                if isinstance(t, ast.Subscript) and str_const(t.slice) in ('SESSION_COOKIE_SECURE', 'SESSION_COOKIE_HTTPONLY') and bool_const(s.value) is False:
                    a.emit('cookie', s.lineno, detail=f'{str_const(t.slice)} is set to False.', fixed_code=f"app.config['{str_const(t.slice)}'] = True")
                if isinstance(t, ast.Subscript) and a.rawname(t.value).endswith('headers') and str_const(t.slice) and \
                        str_const(t.slice).lower() == 'access-control-allow-origin':
                    v = s.value
                    if str_const(v) == '*' or ('Origin' in a.src(v) and 'request' in a.src(v)):
                        a.emit('cors', s.lineno, detail='Access-Control-Allow-Origin is set to "*" or reflects the request Origin header.',
                               fixed_code="ALLOWED = {'https://app.example.com'}\norigin = request.headers.get('Origin')\nif origin in ALLOWED:\n    response.headers['Access-Control-Allow-Origin'] = origin")

    def visit_compare(self, n):
        # timing-unsafe secret comparison: a == b where both are non-constant and one looks like a secret
        if len(n.ops) == 1 and isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
            l, r = n.left, n.comparators[0]
            if isinstance(l, ast.Constant) or isinstance(r, ast.Constant):
                return
            ln, rn = self.a.rawname(l) or self.a.src(l), self.a.rawname(r) or self.a.src(r)
            for side, other in ((ln, r), (rn, l)):
                if TIMING_NAME.search(side.split('.')[-1]) and not isinstance(other, (ast.Constant, ast.List, ast.Tuple)) and 'len(' not in side:
                    self.a.emit('timing', n.lineno, confidence='medium', detail=f'`{short(self.a.src(n), 60)}` compares a secret with ==.',
                                fixed_code=f'import hmac\nif hmac.compare_digest({self.a.src(l)}, {self.a.src(r)}):')
                    break

    def visit_call(self, n):
        a = self.a
        f = a.name(n.func)
        raw = a.rawname(n.func)
        arg0 = n.args[0] if n.args else None
        kw = {k.arg: k.value for k in n.keywords if k.arg}
        kwc = {k: (v.value if isinstance(v, ast.Constant) else None) for k, v in kw.items()}
        t0 = self.taint(arg0) if arg0 is not None else None
        var = arg0 is not None and not isinstance(arg0, ast.Constant)
        line = n.lineno

        def tainted_for(rule, t):
            return t is not None and rule not in t.clean

        for k, v in kw.items():
            if SECRET_NAME.search(k) and not NOT_A_SECRET.search(k) and str_const(v):
                a.emit('secret', n.lineno, detail=f'The argument `{k}=` is a literal string.', fixed_code=fixes.py_secret(k))

        # ---- SQL ----
        if (f.endswith(('.execute', '.executemany', '.executescript', '.raw', '.extra')) or f in ('sqlalchemy.text', 'text', 'RawSQL', 'django.db.models.expressions.RawSQL')) and arg0 is not None:
            if tainted_for('sql', t0):
                self.hit('sql', n, t0, 'User-controlled data reaches the SQL text, so it is parsed as SQL instead of being passed as a parameter.',
                         fixed=fixes.py_sql(n, a), legacy=a.dynamic(arg0) or (isinstance(arg0, ast.Name) and self.is_built(arg0.id)))
            elif (a.dynamic(arg0) or (isinstance(arg0, ast.Name) and self.is_built(arg0.id))) and not self.clean_for(arg0, 'sql'):
                a.emit('sql', line, confidence='medium', fixed_code=fixes.py_sql(n, a),
                       detail='The query is built from non-constant parts (string formatting/concatenation). No user-controlled source was traced to it; '
                              'check where the inserted values come from.',
                       trace=[(line, 'SQL text built at run time')])
        # ---- command execution ----
        shell_call = f in ('os.system', 'os.popen') or f in SHELL_ALWAYS or (f.startswith('subprocess.') and kwc.get('shell') is True)
        if shell_call and var:
            if tainted_for('cmd', t0):
                self.hit('cmd', n, t0, 'User-controlled data is placed in a shell command line, so shell metacharacters run extra commands.',
                         fixed=fixes.py_cmd(n, a))
            elif not self.clean_for(arg0, 'cmd'):
                a.emit('cmd', line, confidence='medium', fixed_code=fixes.py_cmd(n, a),
                       detail='A shell command is built from a non-constant value. No user-controlled source was traced to it.')
        elif f.startswith('subprocess.') and arg0 is not None and not shell_call and tainted_for('cmd', self.first_elt_taint(arg0)):
            self.hit('cmd', n, self.first_elt_taint(arg0), 'User-controlled data selects the program that is executed (argument 0), so the attacker chooses the command.',
                     confidence='medium')
        # ---- eval / exec ----
        if f in ('eval', 'exec') and var:
            if tainted_for('eval', t0):
                self.hit('eval', n, t0, 'User-controlled data is executed as Python code.', fixed=fixes.py_eval(n, a))
            elif not self.clean_for(arg0, 'eval'):
                a.emit('eval', line, confidence='medium', fixed_code=fixes.py_eval(n, a),
                       detail=f'{f}() runs a non-constant string as code. No user-controlled source was traced to it.')
        # ---- deserialization ----
        if f in DESERIALIZE:
            if tainted_for('pickle', t0):
                self.hit('pickle', n, t0, f'{f.split(".")[-1]}() loads data that the user controls, so the user can run code on your server.',
                         fixed=fixes.py_pickle(n, a))
            elif not self.clean_for(arg0, 'pickle'):
                a.emit('pickle', line, confidence='medium', fixed_code=fixes.py_pickle(n, a),
                       detail=f'{f}() can run code while loading. No user-controlled source was traced; make sure the bytes are always produced by you.')
        if f == 'yaml.unsafe_load' or f == 'yaml.load':
            loader = kw.get('Loader') or (n.args[1] if len(n.args) > 1 else None)
            if f == 'yaml.unsafe_load' or not (loader is not None and a.name(loader).endswith(('SafeLoader', 'CSafeLoader'))):
                a.emit('yaml', line, confidence='high' if tainted_for('yaml', t0) else 'medium', fixed_code=fixes.py_yaml(n, a),
                       detail='yaml.load without a safe loader can build arbitrary Python objects.',
                       trace=list(t0.steps) if t0 is not None else [])
        # ---- path traversal ----
        if f in ('open', 'flask.send_file', 'send_file', 'os.remove', 'os.unlink', 'shutil.rmtree', 'os.listdir', 'pathlib.Path', 'Path', 'FileResponse', 'fastapi.responses.FileResponse', 'shutil.copy', 'os.rename') and arg0 is not None:
            guard = self.path_guarded()
            if tainted_for('path', t0) and not guard:
                self.hit('path', n, t0, 'A user-controlled value forms the file path, so `../` or an absolute path escapes the intended folder.',
                         fixed=fixes.py_path(n, a), legacy=a.dynamic(arg0))
            elif f in ('open', 'flask.send_file', 'send_file') and a.dynamic(arg0) and not guard and t0 is None:
                a.emit('path', line, confidence='medium', fixed_code=fixes.py_path(n, a),
                       detail='The path is built at run time. No user-controlled source was traced to it; verify it cannot contain `..`.')
        if raw.endswith('.extractall') and 'filter' not in kw:
            a.emit('zipslip', line, confidence='medium', detail='extractall() writes archive members using the names stored in the archive.',
                   fixed_code="import os\nfor m in zf.namelist():\n    dest = os.path.realpath(os.path.join(target, m))\n    if not dest.startswith(os.path.realpath(target) + os.sep):\n        raise ValueError('unsafe path in archive')\nzf.extractall(target)")
        # ---- SSRF / open redirect ----
        if (f in HTTP_CALLS or f.endswith(('.get', '.post')) and f.split('.')[0] in ('requests', 'httpx', 'client', 'session')) and arg0 is not None:
            if tainted_for('ssrf', t0):
                self.hit('ssrf', n, t0, 'The server requests a URL that the user controls, so it can be pointed at internal services or cloud metadata.',
                         fixed=fixes.py_ssrf(n, a), legacy=a.dynamic(arg0))
            elif a.dynamic(arg0):
                a.emit('ssrf', line, confidence='low', fixed_code=fixes.py_ssrf(n, a), detail='The URL is built at run time; no user-controlled source was traced to it.')
        if f in ('redirect', 'flask.redirect', 'RedirectResponse', 'fastapi.responses.RedirectResponse', 'HttpResponseRedirect', 'django.shortcuts.redirect') and tainted_for('redirect', t0):
            self.hit('redirect', n, t0, 'The browser is redirected to a URL taken from the request.', fixed=fixes.py_redirect(n, a))
        # ---- XSS / SSTI ----
        if f in ('flask.render_template_string', 'render_template_string') and arg0 is not None and tainted_for('ssti', t0):
            self.hit('ssti', n, t0, 'The template source itself is built from user-controlled data (server-side template injection).', fixed=fixes.py_ssti(n, a))
        elif f in ('flask.render_template_string', 'render_template_string', 'flask.Markup', 'markupsafe.Markup', 'Markup', 'django.utils.safestring.mark_safe', 'mark_safe') and arg0 is not None:
            if tainted_for('xss', t0):
                self.hit('xss', n, t0, 'User-controlled data is written into HTML as trusted markup.', fixed=fixes.py_xss(n, a))
            elif a.dynamic(arg0):
                a.emit('xss', line, confidence='medium', fixed_code=fixes.py_xss(n, a),
                       detail='HTML/template text is built from non-constant parts and marked as safe. No user-controlled source was traced.')
        if f in ('jinja2.Template', 'Template', 'jinja2.Environment.from_string') and tainted_for('ssti', t0) and 'jinja2' in a.aliases.get('Template', 'jinja2'):
            self.hit('ssti', n, t0, 'A Jinja2 template is compiled from user-controlled text.', fixed=fixes.py_ssti(n, a))
        if f in ('fastapi.responses.HTMLResponse', 'HTMLResponse', 'starlette.responses.HTMLResponse', 'HttpResponse', 'django.http.HttpResponse') and arg0 is not None and tainted_for('xss', t0) \
                and a.dynamic(arg0) or (f in ('HTMLResponse', 'fastapi.responses.HTMLResponse') and tainted_for('xss', t0)):
            self.hit('xss', n, t0, 'User-controlled data is returned inside an HTML response without escaping.', fixed=fixes.py_xss(n, a))
        if f in ('jinja2.Environment', 'jinja2.Template') and kwc.get('autoescape') is False:
            a.emit('xss', line, detail='autoescape=False disables HTML escaping for every rendered value.', fixed_code=f'{raw}(autoescape=True)')
        # ---- NoSQL ----
        if raw.split('.')[-1] in ('find', 'find_one', 'update_one', 'update_many', 'delete_one', 'delete_many', 'count_documents', 'find_one_and_update', 'aggregate') and arg0 is not None \
                and isinstance(arg0, (ast.Dict, ast.Name, ast.Call, ast.Subscript)) and '.' in raw:
            for tt in self.dict_values_taint(arg0):
                if tt is not None and tt.untyped and 'nosql' not in tt.clean and not tt.numeric:
                    self.hit('nosql', n, tt, 'A value from untyped JSON is placed in a MongoDB query. The client can send an operator object such as {"$ne": null} instead of a string.',
                             fixed=fixes.py_nosql(n, a), confidence='medium')
                    break
        # ---- XML ----
        if f in ('lxml.etree.fromstring', 'lxml.etree.parse', 'lxml.etree.XML', 'xml.dom.minidom.parseString', 'xml.sax.parseString', 'xml.sax.parse') and tainted_for('xxe', t0):
            self.hit('xxe', n, t0, 'User-controlled XML is parsed with a parser that may resolve external entities.', fixed=fixes.py_xxe(n, a), confidence='medium')
        # ---- prompt injection ----
        if LLM_CALLS.search(raw) or LLM_CALLS.search(f):
            self.check_prompt(n, kw)
        # ---- mass assignment ----
        for k in n.keywords:
            if k.arg is None and (a.name(n.func).split('.')[-1][:1].isupper() or raw.split('.')[-1] in ('create', 'update', 'insert_one', 'bulk_create', 'update_or_create')):
                tt = self.taint(k.value)
                if tt is not None and not tt.numeric and (tt.untyped or tt.model is None) and 'massassign' not in tt.clean and not self.is_safe_model_dump(k.value):
                    self.hit('massassign', n, tt, 'All request fields are copied into the model with **, including fields the client should never set.',
                             confidence='medium', fixed=fixes.py_massassign(n, a))
        # ---- crypto / lexical rules ----
        if f in ('hashlib.md5', 'hashlib.sha1') and kwc.get('usedforsecurity') is not False:
            a.emit('hash', line, detail=f'{f.split(".")[-1].upper()} is not collision- or brute-force-resistant.', fixed_code=fixes.py_hash(n, a))
        if f == 'hashlib.new' and (str_const(arg0) or '').lower() in ('md5', 'sha1') and kwc.get('usedforsecurity') is not False:
            a.emit('hash', line, detail='A weak hash algorithm is selected by name.', fixed_code=fixes.py_hash(n, a))
        if (kwc.get('verify') is False and f != 'jwt.decode') or f == 'ssl._create_unverified_context':
            a.emit('tls', line, detail='Certificate verification is disabled for this connection.', fixed_code=fixes.py_tls(n, a))
        if f.endswith('.run') and kwc.get('debug') is True:
            a.emit('debug', line, detail='The development server is started with debug=True.', fixed_code=fixes.py_debug(n, a))
        if f.endswith('.run') and str_const(kw.get('host')) == '0.0.0.0':  # nosec B104 - matches the string being detected
            a.emit('bindall', line, detail='The server listens on every network interface.', fixed_code=fixes.py_bind(n, a))
        if f == 'jwt.decode':
            options_off = any(isinstance(v, ast.Dict) and any(isinstance(c, ast.Constant) and c.value is False for c in v.values) for v in kw.values())
            none_alg = 'algorithms' in kw and any(str_const(c) and str_const(c).lower() == 'none' for c in ast.walk(kw['algorithms']))
            if kwc.get('verify') is False or options_off or none_alg:
                a.emit('jwt', line, detail='The token is decoded without verifying its signature.', fixed_code=fixes.py_jwt(n, a))
        if f == 'tempfile.mktemp':
            a.emit('tmp', line, detail='mktemp() only returns a name; the file is created later, which is racy.', fixed_code=fixes.py_tmp(n, a))
        if f in ('os.chmod', 'os.mkdir', 'os.makedirs'):
            mode = n.args[1] if len(n.args) > 1 else kw.get('mode')
            if isinstance(mode, ast.Constant) and isinstance(mode.value, int) and mode.value & 0o002:
                a.emit('perm', line, detail=f'Mode {oct(mode.value)} is writable by every user.', fixed_code=fixes.py_perm(n, a))
        if f in ('Crypto.Cipher.DES.new', 'Crypto.Cipher.DES3.new', 'Crypto.Cipher.ARC4.new', 'Crypto.Cipher.Blowfish.new', 'DES.new', 'DES3.new', 'ARC4.new') or \
                f.endswith(('algorithms.TripleDES', 'algorithms.ARC4', 'algorithms.Blowfish')):
            a.emit('crypto', line, detail='This cipher is obsolete and breakable.', fixed_code='from cryptography.hazmat.primitives.ciphers.aead import AESGCM\naead = AESGCM(key)  # 256-bit key\nct = aead.encrypt(nonce, data, None)')
        if f in ('rsa.generate_private_key', 'cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key', 'RSA.generate', 'Crypto.PublicKey.RSA.generate'):
            ks = kwc.get('key_size') if kwc.get('key_size') is not None else (n.args[0].value if n.args and isinstance(n.args[0], ast.Constant) and f.endswith('generate') else
                                                                             (n.args[1].value if len(n.args) > 1 and isinstance(n.args[1], ast.Constant) else None))
            if isinstance(ks, int) and ks < 2048:
                a.emit('keysize', line, detail=f'A {ks}-bit RSA key is too small.', fixed_code=f'{raw}(public_exponent=65537, key_size=3072)' if 'generate_private_key' in f else f'{raw}(3072)')
        if f in ('CORSMiddleware', 'fastapi.middleware.cors.CORSMiddleware', 'starlette.middleware.cors.CORSMiddleware') or raw.endswith('add_middleware') and n.args and a.name(n.args[0]).endswith('CORSMiddleware'):
            origins = kw.get('allow_origins')
            wild = origins is not None and any(str_const(e) == '*' for e in ast.walk(origins))
            cred = bool_const(kw.get('allow_credentials')) is True
            if wild and cred:
                a.emit('cors', line, severity='High', detail='allow_origins=["*"] together with allow_credentials=True lets any website make authenticated requests to this API.',
                       fixed_code='app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True,\n                   allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])')
            elif wild:
                a.emit('cors', line, severity='Low', confidence='medium', detail='allow_origins=["*"] lets any website read responses from this API (fine only for public, credential-free data).',
                       fixed_code='allow_origins=["https://app.example.com"]')
        if f in ('flask_cors.CORS', 'CORS') and bool_const(kw.get('supports_credentials')) is True and (
                'origins' not in kw or any(str_const(e) == '*' for e in ast.walk(kw['origins']))):
            a.emit('cors', line, severity='High', detail='CORS(supports_credentials=True) with the default or "*" origins lets any website make authenticated requests.',
                   fixed_code='CORS(app, supports_credentials=True, origins=["https://app.example.com"])')
        if raw.endswith('set_cookie'):
            flags = {k: kwc.get(k) for k in ('httponly', 'secure', 'samesite')}
            name = str_const(arg0) or str_const(kw.get('key')) or ''
            if flags['httponly'] is False or flags['secure'] is False:
                a.emit('cookie', line, detail='The cookie is created with HttpOnly or Secure set to False.', fixed_code=fixes.py_cookie(n, a))
            elif re.search(r'(sess|token|auth|jwt|sid)', name, re.I) and ('httponly' not in kw or 'secure' not in kw):
                a.emit('cookie', line, confidence='medium', detail=f'The session-like cookie "{name}" is missing HttpOnly and/or Secure.', fixed_code=fixes.py_cookie(n, a))
        # ---- local function summaries (taint across function calls) ----
        local = self.local_func(n)
        if local is not None:
            s = a.summaries.get(local)
            if s is not None:
                for (pidx, rule, sline, detail, conf, steps) in s.sinks:
                    if pidx < len(n.args):
                        tt = self.taint(n.args[pidx])
                        if tt is not None and tt.pidx is None and rule not in tt.clean:
                            trace = list(tt.steps) + [(line, f'passed to `{local}()`')] + [x for x in steps if x[0] != line] + [(sline, 'reaches the dangerous call here')]
                            a.emit(rule, sline, detail=detail + f' (the value arrives through `{local}()`.)', trace=trace, confidence=conf)
                        elif tt is not None and tt.pidx is not None:
                            self.summary.sinks.append((tt.pidx, rule, sline, detail, conf, tt.steps))
        # ---- facts used by the logic checks ----
        self.record_facts(n, f, raw, t0)

    def clean_for(self, node, rule):
        """True when every variable in the expression is known and already neutralised for `rule` (int(), shlex.quote, ...)."""
        names = [x.id for x in ast.walk(node) if isinstance(x, ast.Name)]
        funcs = {x.func.id for x in ast.walk(node) if isinstance(x, ast.Call) and isinstance(x.func, ast.Name)}
        names = [x for x in names if x not in funcs]
        if not names:
            return False
        for nm in names:
            t = self.env.get(nm)
            if t is None or rule not in t.clean:
                return False
        return True

    def is_built(self, name_):
        return name_ in self.built

    def first_elt_taint(self, arg0):
        if isinstance(arg0, (ast.List, ast.Tuple)) and arg0.elts:
            return self.taint(arg0.elts[0])
        return None

    def dict_values_taint(self, node):
        if isinstance(node, ast.Dict):
            return [self.taint(v) for v in node.values]
        t = self.taint(node)
        return [t]

    def is_safe_model_dump(self, node):
        s = self.a.src(node)
        return bool(re.search(r'(exclude|include|only|fields)', s))

    def path_guarded(self):
        if self.fn is None:
            return False
        txt = ast.unparse(self.fn) if hasattr(ast, 'unparse') else ''
        return bool(re.search(r'(startswith|is_relative_to|commonpath|realpath|resolve\(\))', txt)) and bool(re.search(r'(startswith|is_relative_to|commonpath)', txt))

    def check_prompt(self, n, kw):
        msgs = kw.get('messages') or kw.get('prompt') or kw.get('contents') or kw.get('system')
        if msgs is None and n.args:
            msgs = n.args[0]
        if msgs is None:
            return
        tt = self.taint(msgs)
        if tt is None or 'prompt' in tt.clean or tt.numeric:
            return
        sys_tainted = False
        for d in ast.walk(msgs):
            if isinstance(d, ast.Dict):
                keys = [str_const(k) for k in d.keys]
                if 'role' in keys:
                    role = str_const(d.values[keys.index('role')])
                    content = d.values[keys.index('content')] if 'content' in keys else None
                    if role == 'system' and content is not None and self.taint(content) is not None and self.a.dynamic(content):
                        sys_tainted = True
        if kw.get('system') is not None and self.taint(kw['system']) is not None:
            sys_tainted = True
        self.hit('prompt', n, tt, 'Untrusted text is sent to an LLM' + (' and is mixed into the system prompt.' if sys_tainted else '.') +
                 ' The text can override your instructions, so treat both the prompt and the model output as untrusted.',
                 confidence='high' if sys_tainted else 'low', severity='High' if sys_tainted else 'Medium', fixed=fixes.py_prompt(n, self.a))

    # ---- facts ------------------------------------------------------------------------------------
    def record_facts(self, n, f, raw, t0):
        last = raw.split('.')[-1]
        asn = self.cur_assign
        direct_assign = asn is not None and (asn.value is n or isinstance(asn.value, ast.Await) and asn.value.value is n)
        is_load = bool(LOAD_ATTR.match(last)) or (last in ('get',) and any(p in raw.split('.')[:-1] for p in LOAD_BASES)) or \
            (last == 'get' and raw.split('.')[0][:1].isupper() and '.' in raw and raw.split('.')[0] not in ('Query', 'Path', 'Body'))
        if last in ('first', 'one', 'one_or_none', 'scalar_one_or_none') and isinstance(n.func, ast.Attribute):
            inner = n.func.value
            if isinstance(inner, ast.Call):
                il = self.a.rawname(inner.func).split('.')[-1]
                if il in ('filter', 'filter_by', 'where', 'find'):
                    is_load = True
        if is_load:
            idt = None
            for x in list(n.args) + [k.value for k in n.keywords]:
                tt = self.taint(x)
                if tt is not None:
                    idt = tt
                    break
            if idt is None and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Call):
                for x in list(n.func.value.args) + [k.value for k in n.func.value.keywords]:
                    tt = self.taint(x)
                    if tt is not None:
                        idt = tt
                        break
            if idt is not None and idt.pidx is None:
                var = None
                if direct_assign and asn.targets and isinstance(asn.targets[0], ast.Name):
                    var = asn.targets[0].id
                self.loads.append(dict(var=var, line=n.lineno, node=n, taint=idt, model=raw.split('.')[0], fn=last))
        if MONEY_VERBS.search(last) or MONEY_VERBS.search(raw.split('.')[0] if '.' in raw else ''):
            for x in list(n.args) + [k.value for k in n.keywords]:
                tt = self.taint(x)
                if tt is not None and tt.pidx is None and not (isinstance(x, ast.Attribute) and False):
                    self.money_calls.append((n, x, tt))
        if SIDE_EFFECT.search(last) or last in ('save', 'commit', 'insert', 'add', 'update', 'delete', 'create'):
            self.side_effects.append((n.lineno, last, raw))

    def on_return(self, s):
        v = s.value
        t = self.taint(v)
        self.returns.append(v)
        if self.fn is not None:
            if t is not None:
                if t.pidx is not None:
                    self.summary.ret.add(t.pidx)
                else:
                    self.summary.ret_taint = t
            # Flask returns str as text/html: reflected XSS
            if self.flask_route and t is not None and t.pidx is None and 'xss' not in t.clean and not t.numeric:
                a = self.a
                is_str_build = a.dynamic(v) or isinstance(v, ast.Name) and self.is_built(v.id)
                wrapper = a.name(v.func) if isinstance(v, ast.Call) else ''
                if is_str_build and not wrapper.endswith(('jsonify', 'escape', 'Response')) :
                    self.hit('xss', s, t, 'The handler returns a string containing user-controlled data. Flask serves a returned str as text/html, so injected markup runs in the browser.',
                             confidence='high', fixed=fixes.py_xss_return(s, a))

    def on_except(self, h):
        if not h.name:
            return
        for n in ast.walk(h):
            if isinstance(n, (ast.Return, ast.Raise)) and n.__dict__.get('value' if isinstance(n, ast.Return) else 'exc') is not None:
                node = n.value if isinstance(n, ast.Return) else n.exc
                s = self.a.src(node)
                if re.search(r'\b(str|repr)\(\s*%s\s*\)|traceback\.format_exc|format_exc\(\)|%s\.args' % (re.escape(h.name), re.escape(h.name)), s) or \
                        re.search(r'detail\s*=\s*f?["\'].*\{%s\}' % re.escape(h.name), s):
                    self.a.emit('infoleak', n.lineno, confidence='medium', detail=f'Exception text (`{h.name}`) is sent back to the caller.',
                                fixed_code=fixes.py_infoleak(h, self.a))
                    return

    # ---- logic checks ------------------------------------------------------------------------------
    def logic_checks(self):
        a, fn = self.a, self.fn
        src = a.src(fn)
        principals = set(self.principals)
        if re.search(r'\b(current_user|request\.user|g\.user|get_jwt_identity|get_current_user|auth\.user)\b', src):
            principals |= {'current_user', 'request.user', 'g.user'}
            self.has_auth = True
        has_admin_gate = bool(re.search(r'\b(%s)\b' % '|'.join(ADMIN_ATTRS), src)) or bool(re.search(r'(has_permission|can_access|can_view|can_edit|authorize|check_permission|check_access|require_admin|is_owner|assert_owner|owns)', src))
        write = self.method in MUTATING or any(s[1] in ('save', 'commit', 'insert', 'update', 'delete', 'create', 'add') for s in self.side_effects)

        # 1. object-level authorization (IDOR / BOLA)
        reported_bola = False
        for ld in self.loads:
            if ld['taint'].numeric and False:
                continue
            var, line, node = ld['var'], ld['line'], ld['node']
            scoped = self.lookup_scoped(node, principals)
            owner_checked = self.owner_check(var, principals, fn)
            if self.has_auth and principals and not scoped and not owner_checked and not has_admin_gate:
                owned = self.looks_owned(ld, src)
                if not owned and self.method not in MUTATING:
                    continue
                idname = short(a.src(node.args[0]) if node.args else a.src(node), 30)
                objname = var or 'the record'
                a.emit('bola', line, detail=f'`{short(a.src(node), 70)}` loads a record using `{idname}` from the request, '
                                            f'but nothing compares {objname}\'s owner with the authenticated user ({", ".join(sorted(principals))}). '
                                            f'Any logged-in user can pass someone else\'s id.',
                       trace=list(ld['taint'].steps) + [(line, 'record loaded by that id with no ownership check afterwards')],
                       confidence=('high' if self.method in MUTATING else 'medium') if owned else 'low',
                       fixed_code=fixes.py_bola(ld, principals, a))
                reported_bola = True
                break
            if not self.has_auth and write and not PUBLIC_FUNC.search(fn.name) and not reported_bola:
                a.emit('noauth', line, confidence='medium',
                       detail=f'`{fn.name}` changes data (method {self.method}) and loads `{short(a.src(node), 60)}` by an id from the request, '
                              'but the handler has no authentication dependency, decorator or user check.',
                       trace=list(ld['taint'].steps), fixed_code=fixes.py_noauth(fn, a))
                reported_bola = True
                break
        # 2. client-controlled money amount
        if self.money_calls:
            checks = self.validated_names(fn)
            for call, arg, tt in self.money_calls:
                if tt.pidx is not None:
                    continue
                names = {x.id for x in ast.walk(arg) if isinstance(x, ast.Name)}
                chain_ok = False
                for nm in names | {a.rawname(x) for x in ast.walk(arg) if isinstance(x, ast.Attribute)}:
                    if nm in checks:
                        chain_ok = True
                if tt.bounded or self.model_bounded(tt, arg):
                    chain_ok = True
                if tt.numeric and not names:
                    pass
                if chain_ok:
                    continue
                if not (MONEY_NAMES.search(a.src(arg)) or MONEY_VERBS.search(a.rawname(call.func))):
                    continue
                a.emit('amount', call.lineno, detail=f'`{short(a.src(arg), 60)}` comes from the request and is passed to `{short(a.rawname(call.func), 40)}` with no upper bound or '
                                                     'sign check against the server-side value. The client can request more than the original total, or a negative number.',
                       trace=list(tt.steps) + [(call.lineno, 'used as a money amount here')], fixed_code=fixes.py_amount(call, arg, self.loads, a, fn))
                break
        # 3. check-then-act race
        self.check_race(fn, src)

    OWNED = re.compile(r'(order|invoice|account|profile|document|file|upload|message|payment|subscription|ticket|address|card|wallet|booking|reservation|cart|'
                       r'comment|note|transaction|refund|project|workspace|report|receipt|appointment|record|patient|claim|task|session|device|key|token)', re.I)

    def looks_owned(self, ld, src):
        """Evidence that the loaded record belongs to a user: its class is a typical owned resource, or the file mentions owner fields."""
        if self.OWNED.search(ld.get('model') or '') or self.OWNED.search(ld.get('var') or ''):
            return True
        return bool(re.search(r'\.(user_id|owner_id|owner|customer_id|created_by|account_id)\b', src))

    def model_bounded(self, tt, arg):
        if tt.model and tt.model in self.a.models:
            for attr in {x.attr for x in ast.walk(arg) if isinstance(x, ast.Attribute)}:
                info = self.a.models[tt.model].get(attr)
                if info and info['bounded']:
                    return True
        return False

    def lookup_scoped(self, node, principals):
        txt = self.a.src(node)
        roots = {p.split('.')[0] for p in principals}
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
            txt += self.a.src(node.func.value)
        return any(re.search(r'\b%s\b' % re.escape(r), txt) for r in roots if r)

    def owner_check(self, var, principals, fn):
        roots = {p.split('.')[0] for p in principals}
        for n in ast.walk(fn):
            if isinstance(n, (ast.Compare,)):
                s = self.a.src(n)
                if any(re.search(r'\b%s\b' % re.escape(r), s) for r in roots if r) and (
                        any(f'.{o}' in s for o in OWNER_ATTRS) or var and re.search(r'\b%s\b' % re.escape(var), s)):
                    return True
            if isinstance(n, ast.Call):
                last = self.a.rawname(n.func).split('.')[-1]
                if re.search(r'(owns|owner|can_|has_perm|authorize|check_|assert_|ensure_|verify_)', last) and (
                        var and any(isinstance(x, ast.Name) and x.id == var for x in ast.walk(n)) or any(isinstance(x, ast.Name) and x.id in roots for x in ast.walk(n))):
                    return True
        return False

    def validated_names(self, fn):
        """Names (and dotted names) that take part in a comparison or min/max/clamp: a sign of server-side validation."""
        out = set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Compare):
                for x in ast.walk(n):
                    if isinstance(x, ast.Name):
                        out.add(x.id)
                    elif isinstance(x, ast.Attribute):
                        out.add(self.a.rawname(x))
            elif isinstance(n, ast.Call) and self.a.name(n.func) in ('min', 'max', 'clamp', 'abs'):
                for x in ast.walk(n):
                    if isinstance(x, ast.Name):
                        out.add(x.id)
            elif isinstance(n, ast.Assert):
                for x in ast.walk(n):
                    if isinstance(x, ast.Name):
                        out.add(x.id)
        return out

    def check_race(self, fn, src):
        if ATOMIC_MARK.search(src):
            return
        body = [s for s in ast.walk(fn) if isinstance(s, ast.If)]
        for iff in body:
            cond_attrs = [x for x in ast.walk(iff.test) if isinstance(x, ast.Attribute) and x.attr in STATE_ATTRS]
            guard = any(isinstance(b, (ast.Raise, ast.Return)) for b in iff.body) or any(isinstance(b, (ast.Raise, ast.Return)) for b in iff.orelse)
            if not cond_attrs or not guard:
                continue
            attr = cond_attrs[0]
            owner = self.a.rawname(attr.value)
            after = [(ln, last, raw) for (ln, last, raw) in self.side_effects if ln > iff.lineno and SIDE_EFFECT.search(last)]
            effect = next(((ln, last, raw) for (ln, last, raw) in after if not last in ('save', 'commit', 'insert', 'add', 'update', 'delete', 'create')), None)
            if effect is None:
                effect = next(iter(after), None)
            if effect is None:
                continue
            # the state field is written after the side effect
            writes = [s for s in ast.walk(fn) if isinstance(s, ast.Assign) and s.lineno > effect[0] and any(
                isinstance(t, ast.Attribute) and t.attr == attr.attr and self.a.rawname(t.value) == owner for t in s.targets)]
            if not writes:
                continue
            self.a.emit('race', effect[0],
                        detail=f'The code checks `{short(self.a.src(iff.test), 50)}` (line {iff.lineno}), then runs `{short(effect[2], 40)}` (line {effect[0]}), '
                               f'and only afterwards sets `{owner}.{attr.attr}` (line {writes[0].lineno}). Two simultaneous requests both pass the check and both perform the action.',
                        trace=[(iff.lineno, 'state is checked here'), (effect[0], 'side effect happens here, before the state is updated'),
                               (writes[0].lineno, 'state is updated only now')],
                        confidence='medium', fixed_code=fixes.py_race(owner, attr.attr, iff, effect, self.loads, self.a, writes[0]))
            return
