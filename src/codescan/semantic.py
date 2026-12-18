"""Business-logic and design checks that need more than "tainted value reaches dangerous call".

They are the textbook mistakes that do not have a single dangerous function to match:

  * authzbypass - a role / admin flag read from the request decides who gets in (`?role=admin`)
  * upload      - a file is saved without checking its type, using the client's file name
  * price       - the price / total of an order comes from the request body
  * amount      - a request number is added to / subtracted from a balance or stock with no sign check
  * race        - shared state (global / static variable) is checked and changed with no lock, while requests run concurrently
  * noauth/bola - handlers that touch records by id with no authentication at all (extends generic.logic)
  * C overflow  - data read from stdin / network travels through a function argument into strcpy()

The functions take the `Generic` analyzer (`g`) so they reuse its lexer, taint environment and finding builder.
The Python analyzer calls `python_extras` for the checks that exist there as simple patterns.
"""
import re

PRIV_NAME = re.compile(r'role|admin|privilege|permission|is_?staff|superuser|access_?level|user_?type|account_?type|usergroup|is_?manager|is_?moderator|isRoot', re.I)
PRIV_LITERAL = re.compile(r'''["'](?:admin|administrator|root|superuser|super_?admin|staff|manager|moderator|owner|true|1)["']''', re.I)
PRIV_LITERAL_STRICT = re.compile(r'''["'](?:admin|administrator|root|superuser|super_?admin|staff|manager|moderator)["']''', re.I)
DECISION = re.compile(r'^\s*(?:\}\s*)?(?:else\s+)?(?:if|elif|elseif|elsif|unless|while|when|case)\b|\?|\bswitch\b|\bassert\b|&&|\|\||\band\b|\bor\b|^\s*return\b')
CMP = re.compile(r'===?|!==?|(?<![<>])==|\.equals\s*\(|\.Equals\s*\(|\bin_array\s*\(|\.includes\s*\(|\.contains\s*\(|\.include\?\s*\(|\bstrcmp\s*\(|\bis\b|\bin\b|\bcompare', re.I)
PRICE_WORD = re.compile(r'(?:\.|->|\[\s*[\'"]|^|\s)(?:unit_?price|price|total(?:_?price)?|sub_?total|amount|cost|discount|fee|rate)\b', re.I)
OWNED_NOUN = re.compile(r'account|user|order|invoice|payment|profile|customer|patient|document|message|transaction|wallet|card|address|ticket|booking|subscription|'
                        r'record|statement|report|employee|member|file|ssn|booking|reservation|cart|credential|setting', re.I)
MONEY_STATE = re.compile(r'balance|stock|credit|points|wallet|funds|inventory|quantity|qty|available|remaining|coins|savings|tokens|reward|cash', re.I)
SYNC = re.compile(r'sync\.|\bMutex\b|\bRWMutex\b|\.Lock\s*\(|\.RLock\s*\(|atomic\.|\bsynchronized\b|\block\s*\(|\bLock\b|Interlocked|Semaphore|ConcurrentHashMap|AtomicInteger|AtomicLong|'
                  r'\bmutex\b|SELECT\b.*FOR UPDATE|[Tt]ransaction|\bcompareAndSet\b|channel|<-\s*\w+|Monitor\.Enter|\[MethodImpl')
SIGN_CHECK = r'(?:[<>]=?\s*0(?:\.0+)?\b|\b0(?:\.0+)?\s*[<>]=?|\bsignum\b|\bpositive\b|\bnegative\b|\babs\s*\(|\bmax\s*\(|\bMath\.(?:max|abs)|\bgt\b|\blt\b|\bgte\b|\blte\b|IsPositive|isPositive|\bclamp\b|\bRange\b|\bMin\b|\bMax\b)'
RANGE_CHECK = r'(?:[<>]=?)'

UPLOAD = {
    'php': dict(sink=r'\bmove_uploaded_file\s*\(', src=r'\$_FILES',
                ok=r'PATHINFO_EXTENSION|in_array\s*\(|getimagesize|mime_content_type|finfo_|\bfinfo\b|exif_imagetype|\ballowed|\bwhitelist|getClientOriginalExtension|->extension\s*\(|mimes:|->guessExtension'),
    'javascript': dict(sink=r'\.mv\s*\(|\bmulter\s*\(|new\s+formidable|\bformidable\s*\(|\bbusboy\b|\bmultiparty\b', src=r'req\.files?\b|multer|formidable|busboy|multiparty|\.mv\s*\(',
                       ok=r'fileFilter|\bextname\b|\bmimetype\b|allowedTypes|allowedExt|ALLOWED|\ballowed\w*|\bwhitelist\b|\bfileType\b|file-type|\.endsWith\s*\('),
    'typescript': dict(sink=r'\.mv\s*\(|\bmulter\s*\(|new\s+formidable|\bformidable\s*\(|\bbusboy\b', src=r'req\.files?\b|multer|formidable|busboy|\.mv\s*\(',
                       ok=r'fileFilter|\bextname\b|\bmimetype\b|allowedTypes|allowedExt|ALLOWED|\ballowed\w*|\bwhitelist\b|\bfileType\b|file-type|\.endsWith\s*\('),
    'java': dict(sink=r'\.transferTo\s*\(|Files\.(?:copy|write)\s*\([^;]*(?:getInputStream|getBytes)', src=r'MultipartFile|Part\b',
                 ok=r'getContentType|\.endsWith\s*\(|\ballowed|ALLOWED|getExtension|\bwhitelist|\bwhiteList|Tika|probeContentType'),
    'csharp': dict(sink=r'\.CopyTo(?:Async)?\s*\(|\.SaveAs\s*\(', src=r'IFormFile|HttpPostedFile|\.Files\b',
                   ok=r'GetExtension|ContentType|\ballowed|\bAllowed|ALLOWED|\.EndsWith\s*\(|\bwhitelist|\bWhitelist|FileSignature|magic'),
    'go': dict(sink=r'\bio\.Copy\s*\(|\bos\.(?:Create|OpenFile)\s*\(|\.SaveUploadedFile\s*\(', src=r'FormFile\s*\(|MultipartForm|\.FormFile\b',
               ok=r'filepath\.Ext|path\.Ext|DetectContentType|\ballowed|\bAllowed|ALLOWED|\.HasSuffix\s*\(|Content-Type|\.Header\.Get'),
    'ruby': dict(sink=r'File\.(?:open|binwrite|write)\s*\(|\.(?:save|store)!?\s*\(|FileUtils\.(?:cp|mv)\s*\(', src=r'original_filename|\.tempfile|ActionDispatch::Http::UploadedFile',
                 ok=r'extname|content_type|\ballowed|\bALLOWED|\bwhitelist|\.include\?\s*\(|content_type_allowlist|extension_allowlist|validates?\s+.*content_type'),
}


# ---- statement level ---------------------------------------------------------------------------------
def visit(g, region, line, text, raw):
    _authz(g, region, line, text, raw)
    _upload(g, region, line, text, raw)


def _authz(g, region, line, text, raw):
    if not DECISION.search(text) and not CMP.search(text):
        return
    if not (CMP.search(raw) or re.search(r'if\s*\(?\s*[\w$.\[\]\'"]+\s*\)?\s*\{?$|if\s*\(?\s*[\w$.\[\]\'"]+\s*\)', raw)):
        return
    src = g.source_in(text)
    tainted_name = None
    if not src:
        for m in re.finditer(r'\$?[A-Za-z_]\w*', text):
            if m.start() > 0 and text[m.start() - 1] == '.' and g.lang != 'php':
                continue
            t = region.env.get(m.group(0))
            if t is not None and t.get('origin_priv') is not False:
                tainted_name = m.group(0)
                break
    if not src and not tainted_name:
        return
    name_ok = bool(PRIV_NAME.search(tainted_name or '')) or bool(src and PRIV_NAME.search(raw))
    literal = bool(PRIV_LITERAL_STRICT.search(raw))
    if not (name_ok or literal):
        return
    # a lookup of the caller's real role on the server makes a request value harmless only if it is what is compared
    if re.search(r'\bif\b|\belif\b|\belsif\b|\bunless\b|\?', text) is None and not literal:
        return
    # request value must be what is compared with the literal/flag: direct source, or a tainted variable whose own name or the compare partner says "privilege"
    if g.lang == 'java' and re.search(r'@(?:PathVariable|RequestParam)\s*\(?[^)]*\)?\s*\w+\s+\w*(?:Id|id)\b', text):
        return
    steps = [(line, f'`{(src or tainted_name)[:40]}` is read from the request, so the caller chooses its value')]
    if tainted_name:
        t = region.env[tainted_name]
        steps = [(ln, (f'`{str(n).strip()[:40]}` (user-controlled input)' if ln == 'source' else n)) for ln, n in t['steps']][-3:] or steps
    steps.append((line, 'the privilege decision is made on that value: ' + ' '.join(raw.split())[:70]))
    g.emit('authzbypass', line, confidence='high' if literal else 'medium', trace=steps,
           detail=f'`{" ".join(raw.split())[:80]}` lets the request decide whether the caller counts as privileged. '
                  'Anyone can send the value that grants access (for example `?role=admin`); nothing proves who the caller really is.')


def _upload(g, region, line, text, raw):
    spec = UPLOAD.get(g.lang)
    if not spec:
        return
    sink = re.search(spec['sink'], raw)
    if not sink:
        return
    win = g.window(line, 40)
    file_scope = '\n'.join(g.nc_lines)
    multer = g.js and re.search(r'\bmulter\s*\(', raw)
    if multer:
        pass  # configuration statement: look at the whole file for a filter
    elif not re.search(spec['src'], win) and not re.search(spec['src'], raw):
        return
    scope = file_scope if multer else win
    if re.search(spec['ok'], scope):
        return
    name_from_client = bool(re.search(r"\$_FILES\s*\[[^\]]+\]\s*\[\s*['\"]name['\"]|originalname|original_filename|getOriginalFilename|\.FileName\b|\.Filename\b|\.filename|\.name\b|header\.Filename", scope))
    steps = [(line, 'a file arrives in the request and its content type / extension is never checked'),
             (line, 'it is written to disk here: ' + ' '.join(raw.split())[:70])]
    g.emit('upload', line, confidence='high' if name_from_client else 'medium', trace=steps,
           detail=('The uploaded file is saved with no extension or content-type allow-list'
                   + (' and the stored name comes from the client, so `../` in the name escapes the upload folder and a `.php/.jsp/.aspx` file ends up executable.'
                      if name_from_client else '. Anyone can upload an executable script or an oversized file.')))


# ---- handler level -----------------------------------------------------------------------------------
def region_checks(g, r):
    if not r.handler:
        return
    body = ' '.join(t for _, t in r.stmts)
    raw_body = ' '.join(g.raw(l) for l, _ in r.stmts)
    _price(g, r, body, raw_body)
    _signless_update(g, r, body, raw_body)
    _shared_state_race(g, r, body, raw_body)


def _lookup_present(g, r):
    """True if some price-like value is read from stored data (a record loaded by id) in this handler."""
    names = {ld['var'] for ld in r.loads if ld.get('var')}
    if not names:
        return False
    for l, t in r.stmts:
        if PRICE_WORD.search(g.raw(l)) and any(re.search(r'(?<![\w$])' + re.escape(n) + r'\b', t) for n in names):
            return True
    return False


def _price(g, r, body, raw_body):
    sp = g.sp
    persists = bool(sp['write_rx'].search(body)) or bool(r.money) or bool(sp['effect_rx'].search(body)) or bool(re.search(r'\b(?:Orders?|Cart|Invoices?|Payments?)\b', body))
    if not persists:
        return
    if _lookup_present(g, r):
        return
    words = r'(?:unit_?price|price|total(?:_?price)?|sub_?total|cost|discount)'
    pat = re.compile(r'(?:\.|->|\[\s*[\'"]|\(\s*[\'"])' + words + r'\b', re.I)
    name_only = re.compile(r'^' + words + r'$', re.I)
    for l, t in r.stmts:
        if t == r.header or re.match(r'\s*(?:\}\s*)?(?:else\s*)?(?:if|elseif|elsif|while|unless|assert|return)\b', t):
            continue
        raw = g.raw(l)
        tt = g.tainted(raw, r.env, 'amount')
        if tt is None:
            continue
        direct = pat.search(raw) and (g.source_in(raw) or re.search(r'(?:req|request|body|input|dto|model|payload|data|cart|item|order|form)\w*\s*(?:\.|->|\[)', raw, re.I))
        if not direct:
            # a request value whose own name says "price" is stored / used to build the order
            stored = sp['write_rx'].search(raw) or re.search(r'\b(?:create|insert|save|add|new)\b|\btotal\w*\s*[:=]', raw, re.I)
            direct = stored and any(name_only.match(i.group(0)) and r.env.get(i.group(0)) is not None for i in re.finditer(r'\$?[A-Za-z_]\w*', raw))
        if not direct:
            continue
        qty = [n for n in r.env if re.search(r'qty|quantity|count', n, re.I)] or (['quantity'] if re.search(r'quantity|qty', raw_body, re.I) else [])
        qcheck = any(re.search(r'quantity|qty', t2, re.I) and re.search(RANGE_CHECK, t2) for _, t2 in r.stmts if t2 != r.header and not re.search(r'=\s*\w+\.(?:quantity|Quantity)', t2))
        extra = ''
        if re.search(r'quantity|qty', raw_body, re.I) and not qcheck:
            extra = ' The quantity from the request is not range-checked either (0, negative or huge values).'
        g.emit('price', l, confidence='high', trace=list(g._trace(tt, l)) + [(l, 'the price / total used for the order is taken from the request')],
               detail=f'`{" ".join(raw.split())[:80]}` uses a price (or total) sent by the client, and the order is then saved or charged with it. '
                      'A buyer can send price 0.01 and pay a cent for anything; no server-side price lookup was found in this handler.' + extra)
        return


def _signless_update(g, r, body, raw_body):
    """balance -= amount / stock += qty where the number comes from the request and nothing rejects values <= 0."""
    op = re.compile(r'^\s*(?P<lhs>[\w$.\[\]\'">-]+?)\s*(?P<op>[+\-]=)\s*(?P<rhs>[^;]+?);?\s*$|^\s*(?P<lhs2>[\w$.\[\]\'">-]+?)\s*=\s*(?P=lhs2)\s*[+\-]\s*(?P<rhs2>[^;]+?);?\s*$')
    for l, t in r.stmts:
        if t == r.header:
            continue
        m = op.match(t)
        if not m:
            continue
        lhs = m.group('lhs') or m.group('lhs2')
        rhs = m.group('rhs') or m.group('rhs2')
        if not MONEY_STATE.search(lhs):
            continue
        tt = g.tainted(rhs, r.env, 'amount')
        if tt is None:
            continue
        names = [i.group(0) for i in re.finditer(r'\$?[A-Za-z_]\w*', rhs) if r.env.get(i.group(0)) is not None] or [rhs.strip()]
        sign_ok = False
        for l2, t2 in r.stmts:
            if l2 == l or t2 == r.header:
                continue
            if re.search(SIGN_CHECK, t2) and any(re.search(r'(?<![\w$])' + re.escape(n) + r'\b', t2) for n in names):
                sign_ok = True
                break
        if sign_ok:
            continue
        if g.sp['numeric_type_rx'].search(' '.join(str(s[1]) for s in tt['steps'])) and re.search(r'uint|unsigned|\bu\d+\b', ' '.join(str(s[1]) for s in tt['steps'])):
            continue
        sub = '-' in m.group('op' ) if m.group('op') else bool(re.search(r'-', t.split('=', 1)[1][:60]))
        g.emit('amount', l, confidence='high',
               trace=list(g._trace(tt, l)) + [(l, f'`{lhs}` is changed by the request value, with no check that it is greater than 0')],
               detail=f'`{" ".join(g.raw(l).split())[:80]}` changes `{lhs}` by a number taken from the request, and no check rejects zero or negative values. '
                      + ('A negative amount reverses the operation: withdrawing -500 adds 500 to the balance, and the "enough funds" check passes trivially.' if sub else
                         'A negative amount subtracts instead of adds, and a huge one overflows the number.'))
        return


GLOBAL_DECL = {
    'go': re.compile(r'^\s*var\s+(\w+)\b(?!\s*\()'),
    'javascript': re.compile(r'^\s*(?:let|var)\s+(\w+)\b|^\s*const\s+(\w+)\s*=\s*(?:\{\s*\}|\[\s*\]|new\s+(?:Map|Set)\b|\{|\[)'),
    'typescript': re.compile(r'^\s*(?:let|var)\s+(\w+)\b|^\s*const\s+(\w+)\s*(?::[^=]+)?=\s*(?:\{\s*\}|\[\s*\]|new\s+(?:Map|Set)\b|\{|\[)'),
    'csharp': re.compile(r'\bstatic\s+(?!readonly\b|class\b|void\b|async\b)[\w<>,\[\]?]+\s+(\w+)\s*(?:=|;)'),
    'java': re.compile(r'\bstatic\s+(?!final\b|class\b|void\b)[\w<>,\[\]?]+\s+(\w+)\s*(?:=|;)'),
}


def _globals(g):
    cache = getattr(g, '_globals', None)
    if cache is not None:
        return cache
    out = set()
    rx = GLOBAL_DECL.get(g.lang)
    top = getattr(g, 'top', None)
    if rx and top:
        for _, t in top.stmts:
            m = rx.search(t)
            if m:
                out.add(next(x for x in m.groups() if x))
    if g.lang == 'go':
        # var ( a int; b int ) blocks
        for m in re.finditer(r'^var\s*\(([^)]*)\)', g.masked, re.M | re.S):
            for line in m.group(1).splitlines():
                mm = re.match(r'\s*(\w+)\s', line)
                if mm:
                    out.add(mm.group(1))
    g._globals = out
    return out


def _shared_state_race(g, r, body, raw_body):
    if g.lang not in GLOBAL_DECL:
        return
    gl = _globals(g)
    if not gl:
        return
    # locals shadow globals
    locals_ = set()
    for _, t in r.stmts:
        for m in re.finditer(r'\b(\w+)\s*(?:,\s*\w+\s*)?:=', t):
            locals_.add(m.group(1))
    if SYNC.search(raw_body) or SYNC.search(g.header_context(r.line, r.header)):
        return
    for name in sorted(gl - locals_):
        wr = re.compile(r'(?<![\w$.])' + re.escape(name) + r'(?:\s*\[[^\]]*\])?\s*(?:[+\-*/]?=(?!=)|\+\+|--)|(?<![\w$.])(?:\+\+|--)\s*' + re.escape(name) + r'\b|(?<![\w$.])' + re.escape(name) + r'\.(?:push|pop|set|delete|add|remove|splice|shift)\s*\(')
        rd = re.compile(r'(?:if|while)\s*\(?[^{;]*(?<![\w$.])' + re.escape(name) + r'(?:\s*\[[^\]]*\])?\s*(?:[<>]=?|[!=]==?)|(?:if|while)\s*\(?[^{;]*[<>]=?\s*' + re.escape(name) + r'\b|(?:if|while)\s*\(?[^{;]*(?<![\w$.])' + re.escape(name) + r'\b')
        writes = [(l, t) for l, t in r.stmts if t != r.header and wr.search(t)]
        if not writes:
            continue
        wl = writes[0][0]
        checks = [(l, t) for l, t in r.stmts if t != r.header and l <= wl and rd.search(t) and not wr.search(t)]
        rmw = bool(re.search(r'(?<![\w$.])' + re.escape(name) + r'\s*(?:[+\-*/]=|\+\+|--)', writes[0][1]))
        if g.js:
            # a single-threaded event loop can only interleave at an await between the check and the write
            if not any(re.search(r'\bawait\b|\.then\s*\(|setTimeout|callback|\bcb\s*\(', t) for l, t in r.stmts if checks and checks[0][0] <= l <= wl):
                continue
        if not checks and not rmw:
            continue
        what = 'checked and then changed' if checks else 'read, modified and written back'
        g.emit('race', wl, confidence='high' if checks else 'medium',
               trace=([(checks[0][0], f'`{name}` is checked here')] if checks else []) + [(wl, f'`{name}` is changed here, with no lock between check and update')],
               detail=f'`{name}` is shared by every request (it is declared outside the handler), and this handler {what} without any lock or atomic operation. '
                      'Requests are served concurrently, so two of them can both pass the check before either one writes: the balance / stock is spent twice (double spending) or an update is lost.')
        return


# ---- C / C++ interprocedural overflow ------------------------------------------------------------------
def c_overflow(g):
    if g.lang not in ('c', 'cpp'):
        return
    funcs = []
    n = len(g.stmts)
    for i, (line, text) in enumerate(g.stmts):
        nxt = i + 1 < n and g.stmts[i + 1][1].strip() == '{'
        try:
            fn = g.match_func(text, nxt)
        except Exception:  # nosec B112 - analysis must survive odd input
            continue
        if fn is not None and fn[0]:
            funcs.append((line, fn[0], fn[1]))
    if not funcs:
        return

    def enclosing(line):
        cur = None
        for f in funcs:
            if f[0] <= line:
                cur = f
        return cur

    sizes = {}
    for line, text in g.stmts:
        for m in re.finditer(r'\b(?:char|wchar_t|unsigned\s+char|uint8_t|BYTE)\s+(\w+)\s*\[\s*(\d+)\s*\]', text):
            f = enclosing(line)
            sizes[(f[1] if f else '', m.group(1))] = (int(m.group(2)), line)
    external = {}
    reader = [(r'\b(?:fgets|gets|fread|getline)\s*\(\s*&?(\w+)', 'stdin / a stream'), (r'\b(?:read|recv|recvfrom)\s*\(\s*[^,]+,\s*&?(\w+)', 'a socket / file descriptor'),
              (r'\bscanf\s*\(\s*[^,]*,\s*&?(\w+)', 'stdin'), (r'\bfscanf\s*\(\s*[^,]+,\s*[^,]*,\s*&?(\w+)', 'a stream'),
              (r'(\w+)\s*=\s*(?:getenv|gets)\s*\(', 'the environment'), (r'(\w+)\s*=\s*argv\s*\[', 'the command line')]
    for line, text in g.stmts:
        for rx, label in reader:
            for m in re.finditer(rx, text):
                f = enclosing(line)
                external[(f[1] if f else '', m.group(1))] = (line, label)
    for line, text in g.stmts:
        m = re.search(r'\b(strcpy|strcat|stpcpy|sprintf)\s*\(\s*&?(\w+)\s*,\s*(?!")&?(\w+)\s*[,)]', text)
        if not m:
            continue
        fn, dst, src = m.group(1), m.group(2), m.group(3)
        f = enclosing(line)
        fname = f[1] if f else ''
        dsz = sizes.get((fname, dst))
        origin = external.get((fname, src))
        steps, via = [], ''
        if origin is None and f and re.search(r'\*\s*' + re.escape(src) + r'\b|\[\s*\]\s*' + re.escape(src) + r'\b|\b' + re.escape(src) + r'\s*\[\s*\]', f[2] or ''):
            # `src` is a parameter: find the callers that pass external data (or a bigger buffer)
            for cl, ct in g.stmts:
                cm = re.search(r'(?<![\w.])' + re.escape(fname) + r'\s*\(([^()]*)\)', ct)
                if not cm or enclosing(cl) is f or ct.strip().startswith(('void', 'int ', 'char')) and '{' in ct:
                    continue
                args = [a.strip().lstrip('&') for a in cm.group(1).split(',')]
                caller = enclosing(cl)
                cname = caller[1] if caller else ''
                for a in args:
                    if (cname, a) in external:
                        origin = external[(cname, a)]
                        asz = sizes.get((cname, a))
                        via = f'`{a}` (up to {asz[0]} bytes, read from {origin[1]} on line {origin[0]}) is passed to `{fname}()` on line {cl}'
                        steps = [(origin[0], f'`{a}` is filled from {origin[1]}'), (cl, f'passed to `{fname}({a})`'), (line, f'`{src}` is copied into `{dst}`')]
                        if asz and dsz and asz[0] <= dsz[0]:
                            origin = None
                        break
                if via:
                    break
        elif origin is not None:
            via = f'`{src}` is filled from {origin[1]} on line {origin[0]}'
            steps = [(origin[0], f'`{src}` is filled from {origin[1]}'), (line, f'`{src}` is copied into `{dst}`')]
        if not via or origin is None:
            continue
        size_txt = f'the {dsz[0]}-byte buffer `{dst}`' if dsz else f'`{dst}`'
        limit = f' Any input longer than {dsz[0] - 1} characters overwrites the stack next to it (saved return address), which allows a crash or code execution.' if dsz else ''
        detail = f'{via}, then {fn}() copies it into {size_txt} with no length check.{limit}'
        for fd in g.findings:
            if fd['rule'] == 'memory' and fd['line'] == line:
                fd['detail'] = detail
                fd['severity'] = 'Critical'
                fd['confidence'] = 'high'
                fd['trace'] = [{'line': ln, 'note': nt, 'code': g.lines[ln - 1].strip()[:120] if 0 < ln <= len(g.lines) else ''} for ln, nt in steps]
                break
        else:
            g.emit('memory', line, detail=detail, severity='Critical', trace=steps)


# ---- Python (pattern level) ----------------------------------------------------------------------------
PY_REQ = r'request\.(?:args|form|values|json|headers|cookies|GET|POST|data|query_params)'
PY_UPLOAD_OK = re.compile(r'secure_filename|allowed_file|splitext|\bALLOWED|\ballowed|\.endswith\s*\(|imghdr|filetype|magic|content_type\s+in|mimetype\s+in|\bwhitelist', re.I)


def python_extras(code, lines, emit):
    """emit(rule, line, **kw). Line-based because the Python AST analyzer keeps these out of its taint model."""
    tainted = {}
    for i, ln in enumerate(lines, 1):
        s = ln.strip()
        if s.startswith('#'):
            continue
        m = re.match(r'(\w+)\s*=\s*(.*' + PY_REQ + r'.*)$', s)
        if m:
            tainted[m.group(1)] = (i, m.group(2))
        elif '=' in s and re.match(r'(\w+)\s*=\s*(\w+)\s*$', s):
            mm = re.match(r'(\w+)\s*=\s*(\w+)\s*$', s)
            if mm.group(2) in tainted:
                tainted[mm.group(1)] = tainted[mm.group(2)]
        if not re.match(r'(?:if|elif|while|assert|return)\b', s) and ' if ' not in s:
            continue
        direct = re.search(PY_REQ, s)
        names = [n for n in tainted if re.search(r'(?<![\w.])' + re.escape(n) + r'\b', s)]
        if not (direct or names):
            continue
        if not re.search(r'==|!=|\bin\b|\bis\b|\.get\s*\(|\bif\s+\w+', s):
            continue
        literal = bool(PRIV_LITERAL_STRICT.search(s))
        namey = bool(PRIV_NAME.search(s)) if direct else any(PRIV_NAME.search(n) or PRIV_NAME.search(tainted[n][1]) for n in names)
        if literal or (namey and re.search(r'==|!=|\bin\b|\bif\s+\w', s)):
            if re.search(r'current_user|g\.user|session\[|request\.user|get_jwt|identity', s):
                continue
            src = tainted[names[0]][0] if names else i
            emit('authzbypass', i, confidence='high' if literal else 'medium',
                 trace=[(src, 'a role / privilege value is read from the request'), (i, 'the access decision uses it: ' + s[:70])],
                 detail=f'`{s[:80]}` lets the request decide whether the caller counts as privileged. Anyone can send the value that grants access (for example `?role=admin`).')
    text = '\n'.join(lines)
    for i, ln in enumerate(lines, 1):
        s = ln.strip()
        if re.search(r'\.save\s*\(', s) and re.search(r'request\.files|\.filename|\bfile\b|\bupload', text) and re.search(r'request\.files|request\.FILES', text):
            start = max(0, i - 40)
            win = '\n'.join(lines[start:i + 5])
            if re.search(r'request\.files|request\.FILES', win) and not PY_UPLOAD_OK.search(win):
                emit('upload', i, confidence='high' if re.search(r'\.filename|\.name\b', win) else 'medium',
                     trace=[(i, 'an uploaded file is saved with no extension / type check: ' + s[:70])],
                     detail='The uploaded file is saved with no extension or content-type allow-list and without `secure_filename`, so the client chooses its name and type '
                            '(`../../app.py`, `shell.py`, oversized files).')
                break
