"""Per-language knowledge for the generic analyzer: where untrusted data comes from, which calls are dangerous,
which functions neutralise it, how request handlers look, and the pattern rules.

Everything here is data (regular expressions). To support another framework or library, add a pattern here.
Patterns run on code with comments and string contents removed (see lexer.py). A string that contains SQL is
replaced by "@SQL@", one that contains an HTML tag by "@HTML@", so rules can still tell what a literal was.
"""
import re

I = re.I
INJ = ['sql', 'cmd', 'eval', 'pickle', 'yaml', 'path', 'ssrf', 'xss', 'ssti', 'redirect', 'nosql', 'xxe', 'prompt', 'zipslip', 'massassign']
SENS = r'(?:token|secret|passw(?:or)?d|passwd|pwd|otp|nonce|salt|session_?id|api_?key|reset_?code|csrf|auth_?code)'
MONEY = (r'\b(?:credit|debit|refund|charge|transfer|payout|deposit|withdraw|settle|addFunds|add_funds|topUp|top_up|addBalance|add_balance|'
         r'createRefund|createCharge|addCredit|add_credit|sendMoney|send_money|issueCredit|reimburse)\w*\s*\(|\bcapture(?:_?payment|_?charge|_?funds)?\s*\(|'
         r'\b(?:refunds|charges|transfers|payouts|paymentIntents|payment_intents)\.create\s*\(|\bRefund\.create\s*\(|\bCharge\.create\s*\(')
EFFECT = (r'\b(?:credit|debit|refund|charge|transfer|payout|deposit|withdraw|capture|send|email|mail|notify|ship|dispatch|publish|issue|grant|redeem|enqueue|'
          r'addFunds|add_funds|topUp)\w*\s*\(|\b(?:refunds|charges|transfers|payouts)\.create\s*\(')
STATE = (r'(?:if|unless|while)\s*\(?[^{;]*?(?P<obj>[\w$]+)(?:\.|->|\[[\'":]?)(?:get_?|is_?)?(?P<attr>status|state|balance|stock|quantity|used|redeemed|claimed|refunded|paid|'
         r'isPaid|isUsed|remaining|credits|available|approved|processed|shipped|delivered|cancelled|canceled)\b[\'"\]]?(?:\(\))?\s*\)?\s*(?:!==?|===?|<=?|>=?|!=|==|\.equals|\.Equals|\?)')
ATOMIC = (r'findOneAndUpdate|findByIdAndUpdate|updateOne|updateMany|\$inc|\$set|[Tt]ransaction|\.lock\b|\block\s*\(|FOR UPDATE|forUpdate|for_update|lock!|with_lock|'
          r'redlock|[Mm]utex|[Ss]emaphore|compareAndSet|\.incr\(|\.decr\(|rowCount|rowsAffected|RowsAffected|modifiedCount|matchedCount|affectedRows|'
          r'synchronized|ReentrantLock|@Version|@Lock|@Transactional|SERIALIZABLE|optimistic|IsolationLevel|RowVersion|ConcurrencyCheck|lockForUpdate|sharedLock|'
          r'update_all|increment!|decrement!|decrement\(|atomic|SELECT.*FOR UPDATE|UPDATE.*WHERE')
PUBLIC = r'(login|logout|register|signup|sign_up|signin|sign_in|token|health|ping|webhook|callback|forgot|reset|verify|oauth|public|index|home|about|contact|static|docs)'
WRITE_NAME = r'^(?:store|update|destroy|delete|create|refund|pay|cancel|post|put|patch|add|remove|edit|save|submit|transfer|charge|redeem|approve|deposit|withdraw)'
ADMIN = (r'\b(?:isAdmin|is_admin|admin\?|hasRole|has_role|hasAuthority|hasPermission|checkPermission|check_permission|canAccess|can_access|can\?|cannot\?|'
         r'authorize|authorise|policy\(|Policy|ability|isOwner|is_owner|assertOwner|ensureOwner|owns\w*|belongsTo|belongs_to|PreAuthorize|PostAuthorize|Secured|RolesAllowed|'
         r'IsInRole|\.role\b|roles?\s*(?:===?|!==?|\.includes|\.contains)|permissions?\b|load_and_authorize_resource|Gate::|->can\(|\$this->authorize)')
OWNER = (r'(?:owner|user_?id|userId|user\.id|user\.ID|user\.Id|customer_?id|customerId|createdBy|created_by|author|account_?id|accountId|tenant|ownerId|owner_id|'
         r'belongsTo|\.user\b|User\b|\.Owner|UserID|CustomerID|buyer|seller_id|member)')
SQLHINT = r'\b(?:select|insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+table|union\s+select|where\s+\w)\b'


def c(p, f=0):
    return re.compile(p, f)


def S(rule, pattern, **opts):
    return (rule, c(pattern, re.I if opts.pop('ci', False) else 0), opts)


def L(rule, pattern, detail, ci=True):
    return (rule, c(pattern, re.I if ci else 0), detail)


COMMON_MESSAGES = {
    'sql': 'User-controlled data reaches the SQL text, so it is parsed as SQL instead of being passed as a parameter.',
    'cmd': 'User-controlled data reaches a command execution, so the attacker chooses what runs (shell metacharacters or an extra argument).',
    'eval': 'User-controlled data is executed as code.',
    'pickle': 'Untrusted bytes are deserialised with a mechanism that can run code or build arbitrary objects.',
    'path': 'A user-controlled value forms a file path, so `../` or an absolute path escapes the intended folder.',
    'ssrf': 'The server requests a URL that the user controls, so it can be pointed at internal services or cloud metadata.',
    'xss': 'User-controlled data is written into HTML without escaping.',
    'ssti': 'The template source is built from user-controlled data (server-side template injection).',
    'redirect': 'The browser is redirected to a URL taken from the request (open redirect).',
    'nosql': 'A value from the request is placed in a database query object; the client can send an operator object such as {"$ne": null}.',
    'xxe': 'XML from the user is parsed by a parser that may resolve external entities.',
    'prompt': 'Untrusted text is sent to an LLM, which can override your instructions. Treat the prompt and the output as untrusted.',
    'massassign': 'All request fields are copied into the model, including fields the client should never set (role, balance, owner...).',
}


def spec(**kw):
    for k in ('load_rx', 'principal_rx', 'write_rx', 'source_rx', 'numeric_rx', 'numeric_type_rx'):
        kw.setdefault(k, r'(?!)')
    kw.setdefault('messages', COMMON_MESSAGES)
    kw.setdefault('all_rules', INJ)
    kw.setdefault('sanitizers', {})
    kw['sanitizers'] = {k: c(v) for k, v in kw['sanitizers'].items()}
    for k in ('source_rx', 'numeric_rx', 'numeric_type_rx', 'route_rx', 'route_hint_rx', 'load_rx', 'money_rx', 'effect_rx', 'principal_rx', 'owner_rx',
              'admin_rx', 'public_rx', 'write_rx', 'atomic_rx', 'state_check_rx', 'handler_param_rx', 'request_param_rx', 'file_principal_rx',
              'file_admin_rx', 'file_handler_rx', 'header_principal_rx', 'path_guard_rx', 'write_name_rx', 'skip_param_rx'):
        v = kw.get(k)
        kw[k] = c(v, re.I if k in ('state_check_rx', 'numeric_type_rx', 'write_name_rx') else 0) if isinstance(v, str) else v
    kw['func_rxs'] = [c(p) for p in kw.get('func_rxs', [])]
    kw['param_rx'] = c(kw['param_rx']) if kw.get('param_rx') else c(r'(?!)(?P<name>x)(?P<type>y)')
    for k in ('load_rx', 'principal_rx', 'write_rx', 'source_rx', 'numeric_rx', 'numeric_type_rx'):
        kw.setdefault(k, r'(?!)')
    kw.setdefault('lexical', [])
    kw.setdefault('lexical_raw', [])
    kw.setdefault('out_params', [])
    kw.setdefault('sinks', [])
    for k, d in (('route_rx', r'(?!)'), ('route_hint_rx', r'(?!)'), ('handler_param_rx', None), ('request_param_rx', None), ('file_principal_rx', None),
                 ('file_admin_rx', None), ('file_handler_rx', None), ('header_principal_rx', None), ('path_guard_rx', None), ('skip_param_rx', None)):
        if kw.get(k) is None and d is not None:
            kw[k] = c(d)
        elif kw.get(k) is None:
            kw[k] = None
    kw['money_rx'] = kw.get('money_rx') or c(MONEY, re.I)
    kw['effect_rx'] = kw.get('effect_rx') or c(EFFECT, re.I)
    kw['state_check_rx'] = c(STATE, re.I)
    kw['atomic_rx'] = kw.get('atomic_rx') or c(ATOMIC)
    kw['public_rx'] = kw.get('public_rx') or c(PUBLIC, re.I)
    kw['owner_rx'] = c(OWNER, re.I)
    kw['admin_rx'] = kw.get('admin_rx') or c(ADMIN)
    kw['write_name_rx'] = c(WRITE_NAME, re.I)
    return kw


# ------------------------------------------------------------------------------------------------------------
# lexical rules shared by several languages
TIMING_NAMES = r'(?:token|secret|signature|hmac|api_?key|password|passwd|digest|csrf|otp)'


def timing_rx(ops=r'[!=]==?', sep=r'(?:\.|->)'):
    """secret-looking name on either side of ==/===, other side not a literal/null."""
    nm = r'[\w$@]*' + TIMING_NAMES + r'\w*'
    other = r'(?!(?:null|nil|undefined|true|false|None|NULL|nullptr)\b)[A-Za-z_$@][\w$@.>\-]*'
    return (r'(?<![\w.$@])' + nm + r'\s*' + ops + r'\s*' + other + r'(?!\s*\()|(?<![\w.$@])' + other + r'\s*' + ops + r'\s*' + nm + r'\b(?!\s*\()')


def secret_rules(assign_ops=r'(?:=|:|=>)', quote=r'["\']'):
    name = r'[\w.$]*?(?:passw(?:or)?d|passwd|pwd|secret|api_?key|apikey|token|private_?key|access_?key|client_?secret|auth_?key)\w*'
    return [('secret', c(r'(?<![\w])\$?' + name + r'\s*\]?\s*' + assign_ops + r'\s*' + quote + r'[^"\'\s]{4,}' + quote, re.I), 'A credential-looking name is assigned a literal value.')]


SECRET_FORMATS = [
    ('AWS access key id', c(r'\bAKIA[0-9A-Z]{16}\b')),
    ('GitHub token', c(r'\bgh[pousr]_[A-Za-z0-9]{30,}\b')),
    ('Slack token', c(r'\bxox[baprs]-[A-Za-z0-9-]{10,}\b')),
    ('API secret key (sk-...)', c(r'\bsk-(?:live-|proj-|ant-)?[A-Za-z0-9_-]{20,}\b')),
    ('private key block', c(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY')),
    ('Google API key', c(r'\bAIza[0-9A-Za-z_-]{35}\b')),
    ('Stripe live key', c(r'\b[sr]k_live_[0-9A-Za-z]{16,}\b')),
]

# ------------------------------------------------------------------------------------------------------------
JS_SOURCE = (r'\b(?:req|request)\.(?:body|query|params|headers|cookies|files|rawBody)\b|\bctx\.request\.(?:body|query)\b|\bctx\.(?:query|params)\b|\bprocess\.argv\b|'
             r'\blocation\.(?:search|hash|href)\b|\bdocument\.(?:location|URL|referrer|cookie)\b|\bwindow\.(?:name|location)\b|'
             r'\bevent\.(?:body|queryStringParameters|pathParameters|headers)\b')
JS_FUNCS = [
    r'\bfunction\b\s*\*?\s*(?P<name>\w*)\s*\((?P<params>[^()]*)\)\s*(?::[^{]+)?\{\s*$',
    r'\((?P<params>[^()]*)\)\s*(?::\s*[^{=]+)?=>\s*\{\s*$',
    r'\b(?P<params>\w+)\s*=>\s*\{\s*$',
    r'^(?:public\s+|private\s+|protected\s+|static\s+|async\s+|get\s+|set\s+)*(?P<name>\w+)\s*\((?P<params>[^()]*)\)\s*(?::\s*[^{]+)?\{\s*$',
]
JS = spec(
    source_rx=JS_SOURCE,
    numeric_rx=r'\b(?:parseInt|parseFloat|Number|BigInt|isNaN|isFinite|ObjectId|isValidObjectId|Math\.\w+|uuidValidate|validate)\s*\(|\bNumber\.\w+\s*\(',
    numeric_type_rx=r'^(?:number|boolean|bigint)$',
    sanitizers={
        'sql': r'\b(?:escape|escapeId|SqlString\.escape|mysql\.escape|pool\.escape)\s*\(',
        'cmd': r'\b(?:shellEscape|shell-quote|quote|escapeShell)\s*\(',
        'xss': r'\b(?:escapeHtml|escape|sanitize|sanitizeHtml|DOMPurify\.sanitize|xss|he\.encode|encodeURIComponent|validator\.escape|htmlEscape|textContent)\b',
        'path': r'\b(?:path\.basename|sanitize-?[fF]ilename|sanitizeFilename|basename)\s*\(',
        'redirect': r'\b(?:isSafe\w*|isLocal\w*|validateRedirect|allowlist|whitelist)\b',
        'ssrf': r'\b(?:isAllowed\w*|allowlist|whitelist|validateUrl|isSafeUrl)\b',
        'nosql': r'\b(?:String|sanitize|mongoSanitize|toString)\s*\(|\btypeof\b',
    },
    func_rxs=JS_FUNCS,
    route_rx=r'\b(?:app|router|\w*[Rr]outer|server|fastify|api|route|routes)\.(?P<method>get|post|put|patch|delete|all)\s*\(|@(?P<method2>Get|Post|Put|Patch|Delete)\s*\(',
    route_hint_rx=r'\b(?:res|response|reply)\.(?:send|json|status|render|redirect|sendStatus|end)\b',
    param_rx=r'@(?:Param|Query|Body|Headers)\((?:[^)]*)\)\s*(?P<name>\w+)\s*(?::\s*(?P<type>\w+))?',
    load_rx=r'\b(?:findById|findByPk|findOne|findUnique|findFirst|findOneBy|getById|findByIdAndUpdate|findOneAndUpdate|findByIdAndDelete|findOneOrFail|findOneByOrFail|findUniqueOrThrow|findFirstOrThrow|findOneById)\s*\(',
    principal_rx=r'\b(?:req\.user|request\.user|req\.auth|req\.session|req\.userId|currentUser|ctx\.state\.user|res\.locals\.user|CurrentUser|AuthUser|GetUser|session\.user|token\.sub|decoded\.\w+)\b',
    file_principal_rx=r'\.use\(\s*(?:auth|authenticate|verifyToken|requireAuth|passport\.authenticate|authMiddleware|jwtAuth|checkJwt)\b|@UseGuards\(\s*\w*Auth|AuthGuard\b',
    header_principal_rx=r'\b(?:authenticate|requireAuth|isAuthenticated|authMiddleware|verifyToken|passport\.authenticate|ensureLoggedIn|jwtAuth|checkJwt|auth|protect|requireLogin|ensureAuth|isLoggedIn)\b\s*[,)]|@UseGuards|AuthGuard',
    write_rx=r'\.(?:save|update\w*|delete\w*|create\w*|insert\w*|remove|destroy|set)\s*\(',
    out_params=[],
    sinks=[
        S('sql', r'\.(?:query|execute|raw|queryRaw|\$queryRawUnsafe|\$executeRawUnsafe|exec|run|all|prepare)\s*\('),
        S('sql', r'\bsequelize\.query\s*\('),
        S('cmd', r'(?<![\w.])(?:exec|execSync)\s*\(|\b(?:child_process|cp)\.(?:exec|execSync)\s*\('),
        S('cmd', r'\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(', arg=0, require=r'shell\s*:\s*true|sh\b|bash\b|cmd'),
        S('eval', r'(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runInContext|runInNewContext|runInThisContext|Script)\s*\(|\bsetTimeout\s*\(\s*(?=[^)]*$)', always=True),
        S('xss', r'\.(?:innerHTML|outerHTML)\s*(?:\+)?=(?!=)', assign=True),
        S('xss', r'\bdocument\.(?:write|writeln)\s*\('),
        S('xss', r'\bres\.(?:send|write)\s*\(', plain_echo=True),
        S('xss', r'\.insertAdjacentHTML\s*\('),
        S('xss', r'\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:', assign=True),
        S('xss', r'\.\s*(?:html|append|prepend|after|before)\s*\(', skip=r'\.(?:append|prepend)\(\s*(?:"|\$\()'),
        S('xss', r'\bres\.(?:send|write|end)\s*\(', dynamic_html=True),
        S('path', r'\bfs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|unlink|unlinkSync|readdir|readdirSync|rm|rmSync|appendFile|access|stat|existsSync|promises\.\w+)\s*\(|\bres\.(?:sendFile|download)\s*\(|\bfsp?\.\w+\s*\('),
        S('path', r'\bpath\.(?:join|resolve)\s*\(', confidence='medium'),
        S('ssrf', r'(?<![\w.])(?:axios(?:\.(?:get|post|put|delete|request|head))?|fetch|got|needle|superagent\.\w+|request|urllib\.request)\s*\(|\bhttps?\.(?:get|request)\s*\(|\bnew\s+URL\s*\(', arg=0),
        S('redirect', r'\bres\.redirect\s*\('),
        S('nosql', r'\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\s*\(', skip=r'^\s*$', confidence='medium', nosql=True),
        S('pickle', r'\bserialize\.unserialize\s*\(|\bunserialize\s*\(|\byaml\.load\s*\(|\bv8\.deserialize\s*\('),
        S('ssti', r'\b(?:ejs|pug|handlebars|Handlebars|nunjucks|mustache|doT|_)\.(?:render|compile|renderString|template)\s*\('),
        S('massassign', r'(?:\.create|\.insertOne|\.updateOne|\.update|\.findByIdAndUpdate|\bObject\.assign|\.set|\.insertMany|\bnew\s+[A-Z]\w*)\s*\(', arg='all', massassign=True),
        S('prompt', r'\b(?:chat\.completions\.create|messages\.create|generateContent|completions\.create|responses\.create|llm\.invoke|chain\.invoke|ollama\.(?:chat|generate))\s*\(', arg='all', confidence='medium'),
        S('xxe', r'\b(?:libxmljs|xml2js)\.\w+\s*\(', arg=0, confidence='medium'),
    ],
    lexical=[
        L('random', SENS + r'\w*\s*(?:=|:)\s*[^;]*\bMath\.random\s*\(', 'Math.random() is predictable and must not generate secrets or tokens.'),
        L('random', r'\bMath\.random\s*\(\)[^;]*\.toString\s*\(\s*(?:36|16)\s*\)\s*\.(?:slice|substr|substring)', 'Math.random().toString(36) is a predictable id, not a secret.'),
        L('timing', timing_rx(), 'A secret is compared with == / ===, which leaks length and prefix through timing.'),
    ],
    lexical_raw=[
        *secret_rules(),
        L('hash', r'createHash\s*\(\s*[\'"](?:md5|sha1|md4|ripemd160)[\'"]', 'MD5/SHA-1 are broken for security use.'),
        L('hash', r'\b(?:md5|sha1)\s*\(', 'MD5/SHA-1 are broken for security use.'),
        L('tls', r'rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\'"\]]?\s*=\s*[\'"]?0|strictSSL\s*:\s*false|checkServerIdentity\s*:\s*\(\)\s*=>\s*(?:undefined|null)', 'Certificate verification is turned off.'),
        L('jwt', r'jwt\.decode\s*\(|algorithms?\s*:\s*\[\s*[\'"]none[\'"]|ignoreExpiration\s*:\s*true|verify\s*:\s*false', 'JWT signature or expiry is not enforced.'),
        L('cors', r'(?:origin\s*:\s*[\'"]\*[\'"]|Access-Control-Allow-Origin[\'"]?\s*[,:]\s*[\'"]\*[\'"])', 'Any website can read responses from this API.'),
        L('cors', r'\bcors\s*\(\s*\)|origin\s*:\s*(?:true|\(\s*origin|\w+\s*=>\s*(?:cb|callback))|origin\s*:\s*req\.headers\.origin', 'CORS allows every origin (or reflects the request origin).'),
        L('cookie', r'(?:httpOnly|secure)\s*:\s*false', 'The cookie is created without HttpOnly or Secure.'),
        L('csrf', r'\bcsrf\s*:\s*false|\bcsurf\b.*ignore', 'CSRF protection is switched off.'),
        L('crypto', r'createCipher\s*\(|createCipheriv\s*\(\s*[\'"](?:des|rc4|bf|aes-\d+-ecb|des-ede)', 'Obsolete or unauthenticated cipher / mode.'),
        L('bindall', r'\.listen\s*\([^)]*[\'"]0\.0\.0\.0[\'"]', 'The server listens on every network interface.'),
        L('infoleak', r'res\.(?:send|json|status\(\d+\)\.(?:send|json))\s*\([^;]*\b(?:err|error|e)\.(?:stack|message)\b', 'Error details are sent back to the caller.'),
        L('debug', r'\bdebug\s*:\s*true\b', 'Debug is switched on in code.'),
        L('keysize', r'modulusLength\s*:\s*(?:512|768|1024)\b', 'RSA key shorter than 2048 bits.'),
    ],
)
TS = JS

# ------------------------------------------------------------------------------------------------------------
JAVA = spec(
    source_rx=r'\b(?:request|req)\.(?:getParameter|getParameterValues|getHeader|getQueryString|getCookies|getInputStream|getReader|getRequestURI|getPathInfo|getParameterMap)\b|\bSystem\.in\b|\bargs\[',
    numeric_rx=r'\b(?:Integer\.parseInt|Long\.parseLong|Double\.parseDouble|Integer\.valueOf|Long\.valueOf|UUID\.fromString|new\s+BigDecimal|Boolean\.parseBoolean|Float\.parseFloat)\s*\(',
    numeric_type_rx=r'^(?:int|long|short|Integer|Long|UUID|boolean|Boolean|double|Double|float|Float|BigDecimal|BigInteger|LocalDate|LocalDateTime|Instant)$',
    sanitizers={
        'sql': r'\b(?:ESAPI\.encoder\(\)\.encodeForSQL|StringEscapeUtils\.escapeSql)\s*\(',
        'xss': r'\b(?:escapeHtml\w*|HtmlUtils\.htmlEscape|ESAPI\.encoder\(\)\.encodeForHTML|Encode\.forHtml\w*|StringEscapeUtils\.escapeHtml\d?|OWASP\.sanitize|policy\.sanitize)\s*\(',
        'path': r'\b(?:FilenameUtils\.getName|getFileName\(\)\.toString)\s*\(|Paths\.get\([^)]*\)\.getFileName',
        'cmd': r'\b(?:ESAPI\.encoder\(\)\.encodeForOS|shellEscape)\s*\(',
    },
    func_rxs=[r'(?:(?:public|private|protected|static|final|synchronized|abstract|default)\s+)*(?:[\w<>\[\],.?]+\s+)+(?P<name>\w+)\s*\((?P<params>[^;{}]*)\)\s*(?:throws\s+[\w., ]+)?\s*\{?\s*$'],
    route_rx=r'@(?P<method>Get|Post|Put|Patch|Delete|Request)Mapping|@(?P<method2>GET|POST|PUT|DELETE|PATCH)\b',
    route_hint_rx=r'\bResponseEntity\b|\bresponse\.(?:getWriter|sendRedirect|setStatus)\b',
    param_rx=r'@(?:RequestParam|PathVariable|RequestBody|RequestHeader|ModelAttribute|CookieValue|QueryParam|PathParam|FormParam)(?:\([^)]*\))?\s+(?:@\w+\s+)*(?:final\s+)?(?P<type>[\w<>\[\],.? ]+?)\s+(?P<name>\w+)\s*(?=[,)])',
    load_rx=r'\b(?:deleteById|deleteAllById|existsById|findById|getById|getReferenceById|findOne|findByIdOrThrow|getOne|findOrder\w*|get\w*ById|find\w*ById|findBy\w+|orElseThrow)\s*\(|\.(?:find|getReference)\s*\(\s*[A-Z]\w*\.class\s*,',
    principal_rx=r'\b(?:principal|Principal|getPrincipal|authentication|Authentication|SecurityContextHolder|getCurrentUser|currentUser|userDetails|UserDetails|AuthenticationPrincipal|getUserId|jwt\.getSubject|getUserPrincipal|loggedInUser|authUser)\b',
    file_principal_rx=r'@PreAuthorize|@Secured|@RolesAllowed|\.authenticated\s*\(\)|@AuthenticationPrincipal|SecurityContextHolder|HttpSecurity|WebSecurityConfigurerAdapter',
    write_rx=r'\.(?:save|saveAndFlush|delete\w*|update\w*|persist|merge|remove|create\w*|insert\w*|set[A-Z]\w*)\s*\(',
    sinks=[
        S('sql', r'\b(?:executeQuery|executeUpdate|execute|addBatch|prepareStatement|prepareCall|createQuery|createNativeQuery|nativeQuery|queryForObject|queryForList|queryForMap|queryForRowSet|batchUpdate|update|query|setSql)\s*\('),
        S('cmd', r'\bRuntime\.getRuntime\(\)\s*\.\s*exec\s*\(|\bnew\s+ProcessBuilder\s*\(|\bProcessBuilder\.command\s*\(', arg='all'),
        S('eval', r'\.(?:eval|evaluate|parseExpression|getValue)\s*\(|\bOgnl\.getValue\s*\(|\bnew\s+GroovyShell\b', skip=r'\bgetValue\s*\(\s*\)'),
        S('pickle', r'\bnew\s+ObjectInputStream\s*\(|\bnew\s+XMLDecoder\s*\(|\.readUnshared\s*\(|\bnew\s+Yaml\s*\(\s*\)\s*\.(?:load|loadAll)\s*\(|\.enableDefaultTyping\s*\(|\.activateDefaultTyping\s*\(', always=True, arg='all'),
        S('path', r'\bnew\s+File\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(|\bnew\s+FileInputStream\s*\(|\bnew\s+FileReader\s*\(|\bFiles\.(?:read\w*|newInputStream|newBufferedReader|copy|delete\w*|write\w*|lines|list|walk|exists)\s*\(|\bnew\s+FileOutputStream\s*\(|\bnew\s+ClassPathResource\s*\(|\.getResourceAsStream\s*\(',
          arg='all', guard=True),
        S('ssrf', r'\bnew\s+(?:[\w.]+\.)?URL\s*\(|\bURI\.create\s*\(|\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange)\s*\(|\bnew\s+HttpGet\s*\(|\bnew\s+HttpPost\s*\(|\bHttpRequest\.newBuilder\s*\(|\.uri\s*\(', arg=0),
        S('redirect', r'\bsendRedirect\s*\(|\bnew\s+RedirectView\s*\(|\bModelAndView\s*\(\s*""\s*\+'),
        S('xss', r'\.getWriter\(\)\s*\.\s*(?:print|println|write|append|printf|format)\s*\(|\bout\.(?:print|println|write)\s*\(', dynamic_html=True),
        S('xxe', r'\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|XMLReaderFactory)\.(?:newInstance|createXMLReader)\s*\(|\bnew\s+SAXBuilder\s*\(',
          always=True, arg='all', window_skip=r'disallow-doctype-decl|FEATURE_SECURE_PROCESSING|IS_SUPPORTING_EXTERNAL_ENTITIES|ACCESS_EXTERNAL_|XMLConstants\.|setExpandEntityReferences\s*\(\s*false|external-general-entities'),
        S('massassign', r'\bBeanUtils\.copyProperties\s*\(|\bmapper\.readerForUpdating\s*\(|\.convertValue\s*\(', arg='all', massassign=True, confidence='medium'),
    ],
    path_guard_rx=r'getCanonicalPath|toRealPath|\.normalize\(\)|startsWith\s*\(|isInside|isSafePath|FilenameUtils\.getName',
    lexical=[
        L('random', SENS + r'\w*\s*=\s*[^;]*\b(?:new\s+Random\s*\(|Math\.random\s*\()', 'java.util.Random / Math.random are predictable; use SecureRandom.'),
        L('timing', timing_rx(), 'A secret is compared with ==; use MessageDigest.isEqual.'),
        L('timing', r'\b\w*(?:token|secret|signature|hmac|apiKey|password|digest|Token|Secret|Signature|Hmac|ApiKey|Password)\w*\s*\.equals\s*\(|\.equals\s*\(\s*\w*(?:token|secret|signature|hmac|apiKey|password|digest|Token|Secret|Signature|Hmac|ApiKey|Password)\w*\s*\)', 'String.equals on a secret leaks timing; use MessageDigest.isEqual.'),
    ],
    lexical_raw=[
        *secret_rules(assign_ops='='),
        L('hash', r'MessageDigest\.getInstance\s*\(\s*"(?:MD5|MD2|SHA-?1)"', 'MD5/SHA-1 are broken for security use.'),
        L('crypto', r'Cipher\.getInstance\s*\(\s*"(?:DES|DESede|RC4|RC2|Blowfish|AES)(?:/ECB[^"]*|/[A-Z]+/[A-Za-z0-9]+)?"\s*\)', 'DES/RC4/ECB (and bare "AES", which defaults to ECB) are not secure.'),
        L('tls', r'ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustAllStrategy|TrustSelfSignedStrategy|\(\s*hostname\s*,\s*session\s*\)\s*->\s*true|checkServerTrusted\s*\([^)]*\)\s*(?:throws[^{]*)?\{\s*\}|SSLContext\.getInstance\s*\(\s*"(?:SSL|SSLv3|TLSv1|TLSv1\.1)"', 'Certificate or hostname verification is disabled / old protocol.'),
        L('cors', r'@CrossOrigin\s*(?:\(\s*\))?\s*$|origins\s*=\s*"\*"|allowedOrigins\s*\(\s*"\*"\s*\)|addAllowedOrigin\s*\(\s*"\*"\s*\)|allowedOriginPatterns\s*\(\s*"\*"', 'Any website can call this API from a browser.'),
        L('csrf', r'\.csrf\s*\(\s*\)\s*\.disable\s*\(\)|csrf\s*\(\s*(?:AbstractHttpConfigurer::disable|\w+\s*->\s*\w+\.disable\s*\(\s*\))\s*\)', 'CSRF protection is disabled.'),
        L('cookie', r'\.setHttpOnly\s*\(\s*false|\.setSecure\s*\(\s*false', 'The cookie is created without HttpOnly or Secure.'),
        L('jwt', r'\bJWT\.decode\s*\(|\.parseClaimsJwt\s*\(|\.setSigningKey\s*\(\s*""\s*\)', 'The token is decoded without verifying its signature.'),
        L('infoleak', r'(?:return|ResponseEntity|getWriter)[^;]*\b(?:e|ex|exception)\.(?:getMessage|toString|getStackTrace)\s*\(\)', 'Exception text is sent back to the caller.'),
        L('keysize', r'KeyPairGenerator[^;]*initialize\s*\(\s*(?:512|768|1024)\s*\)|\.initialize\s*\(\s*(?:512|768|1024)\s*\)', 'RSA key shorter than 2048 bits.'),
        L('xxe', r'setFeature\s*\(\s*"[^"]*(?:external-general-entities|load-external-dtd)"\s*,\s*true', 'External entities are explicitly enabled.'),
    ],
)

# ------------------------------------------------------------------------------------------------------------
GO = spec(
    source_rx=r'\br\.(?:URL\.Query\(\)\.Get|FormValue|PostFormValue|Header\.Get|Cookie|URL\.Path|URL\.RawQuery|Body|Form|PostForm)\b|\bmux\.Vars\s*\(|\bchi\.URLParam\s*\(|'
              r'\b(?:c|ctx)\.(?:Param|Query|PostForm|DefaultQuery|GetHeader|BindJSON|ShouldBindJSON|Bind|ShouldBind|FormValue|QueryParam|Cookie|Params\.ByName|Request\.URL\.Query)\b|\bos\.Args\b|\bos\.Stdin\b',
    numeric_rx=r'\b(?:strconv\.(?:Atoi|ParseInt|ParseFloat|ParseUint|ParseBool)|uuid\.Parse|primitive\.ObjectIDFromHex)\s*\(',
    numeric_type_rx=r'^(?:int|int64|int32|uint|uint64|float64|float32|bool|uuid\.UUID)$',
    sanitizers={'path': r'\bfilepath\.Base\s*\(|\bpath\.Base\s*\(', 'xss': r'\b(?:html\.EscapeString|template\.HTMLEscapeString|url\.QueryEscape|bluemonday\.\w+)\s*\(', 'cmd': r'\bshellescape\.Quote\s*\('},
    func_rxs=[r'^func\s*(?:\([^)]*\)\s*)?(?P<name>\w+)\s*\((?P<params>[^)]*)\)[^{]*\{?\s*$', r'\bfunc\s*\((?P<params>[^)]*)\)[^{]*\{\s*$'],
    handler_param_rx=r'http\.ResponseWriter\s*,\s*\w+\s*\*http\.Request|\*gin\.Context|echo\.Context|\*fiber\.Ctx',
    route_hint_rx=r'\b(?:w\.Write|json\.NewEncoder\(w\)|c\.JSON|c\.String|http\.Error|fmt\.Fprint\w*\(w)\b',
    param_rx=r'(?!)(?P<name>x)(?P<type>y)',
    load_rx=r'\.(?:First|Take|Last|FindOne|GetByID|FindByID|GetOrder\w*|Get\w*ByID|One)\s*\(|\bdb\.Find\s*\(',
    principal_rx=r'\b(?:user\.ID|userID|UserID|claims\.\w+|ctx\.Value|GetUserID|currentUser|session\.Values|c\.MustGet|auth\.User|r\.Context\(\)\.Value|GetClaims)\b|c\.Get\s*\(\s*"user',
    file_principal_rx=r'\bAuthMiddleware\b|\bjwtmiddleware\b|\bRequireAuth\b|\bauth\.Required\b|\.Use\(\s*\w*[Aa]uth',
    write_rx=r'\.(?:Save|Update\w*|Delete\w*|Create\w*|Insert\w*|Exec|ExecContext)\s*\(',
    sinks=[
        S('sql', r'\.(?:Query|QueryRow|Exec|QueryContext|ExecContext|QueryRowContext|Raw|Prepare|PrepareContext|Select|Get|Where|Order|Having|Joins)\s*\(', arg='sqlarg'),
        S('cmd', r'\bexec\.Command(?:Context)?\s*\(', arg='all'),
        S('path', r'\b(?:os\.(?:Open|OpenFile|ReadFile|Create|Remove|RemoveAll|WriteFile|Stat|Mkdir\w*)|ioutil\.(?:ReadFile|WriteFile)|http\.ServeFile|filepath\.Join|http\.Dir)\s*\(', arg='all', guard=True),
        S('ssrf', r'\bhttp\.(?:Get|Post|Head|PostForm)\s*\(|\bhttp\.NewRequest(?:WithContext)?\s*\(|\bclient\.(?:Get|Post|Do)\s*\(', arg='all'),
        S('redirect', r'\bhttp\.Redirect\s*\(|\bc\.Redirect\s*\(', arg='all'),
        S('xss', r'\btemplate\.(?:HTML|JS|URL|HTMLAttr)\s*\(', arg='all'),
        S('xss', r'\bfmt\.Fprint(?:f|ln)?\s*\(\s*w\b', arg='all', dynamic_html=True),
        S('xss', r'\bw\.Write\s*\(\s*\[\]byte\s*\(', arg='all', dynamic_html=True),
    ],
    path_guard_rx=r'strings\.HasPrefix|filepath\.Rel\b|filepath\.Abs\b|EvalSymlinks',
    lexical=[
        L('random', SENS + r'\w*\s*:?=\s*[^\n;]*\brand\.(?:Int|Intn|Int63|Int31|Read|Float64|Uint32|Uint64)\w*\s*\(', 'math/rand is predictable; use crypto/rand.'),
        L('timing', timing_rx(), 'A secret is compared with ==; use subtle.ConstantTimeCompare.'),
    ],
    lexical_raw=[
        *secret_rules(assign_ops=r'(?::=|=|:)'),
        L('hash', r'\b(?:md5|sha1)\.(?:New|Sum)\s*\(', 'MD5/SHA-1 are broken for security use.'),
        L('tls', r'InsecureSkipVerify\s*:\s*true|InsecureSkipVerify\s*=\s*true|MinVersion\s*:\s*tls\.VersionSSL30|MinVersion\s*:\s*tls\.VersionTLS1[01]\b', 'Certificate verification is disabled or the TLS floor is too low.'),
        L('crypto', r'\bdes\.New(?:TripleDES)?Cipher\s*\(|\brc4\.NewCipher\s*\(', 'DES/RC4 are broken.'),
        L('cors', r'Access-Control-Allow-Origin["\']\s*,\s*["\']\*|AllowAllOrigins\s*:\s*true|AllowOrigins\s*:\s*\[\]string\{\s*"\*"', 'Any website can call this API from a browser.'),
        L('cookie', r'HttpOnly\s*:\s*false|Secure\s*:\s*false', 'The cookie is created without HttpOnly or Secure.'),
        L('jwt', r'\bParseUnverified\s*\(|SigningMethodNone|jwt\.UnsafeAllowNoneSignatureType', 'The token signature is not verified.'),
        L('keysize', r'rsa\.GenerateKey\s*\([^,]+,\s*(?:512|768|1024)\s*\)', 'RSA key shorter than 2048 bits.'),
        L('bindall', r'ListenAndServe\s*\(\s*"0\.0\.0\.0', 'The server listens on every network interface.'),
        L('infoleak', r'(?:http\.Error|c\.JSON|c\.String|fmt\.Fprint\w*)\s*\([^)]*\berr\.Error\s*\(\)', 'The raw error text is sent back to the caller.'),
    ],
)

# ------------------------------------------------------------------------------------------------------------
PHP = spec(
    source_rx=r'\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|\$request->(?!user\b|session\b|ip\b|method\b|route\b|is\b|ajax\b|expectsJson\b|validate\b|file\b)\w+|\$this->request->|php://input|\$argv\b',
    numeric_rx=r'\b(?:intval|floatval|absint|is_numeric|ctype_digit|filter_var\s*\([^)]*FILTER_VALIDATE_(?:INT|FLOAT))\s*\(|\(\s*(?:int|integer|float|double)\s*\)',
    numeric_type_rx=r'^(?:int|float|bool)$',
    sanitizers={
        'sql': r'\b(?:mysqli_real_escape_string|real_escape_string|addslashes|pg_escape_string|esc_sql|quote)\s*\(',
        'cmd': r'\b(?:escapeshellarg|escapeshellcmd)\s*\(',
        'xss': r'\b(?:htmlspecialchars|htmlentities|esc_html|esc_attr|esc_url|strip_tags|wp_kses|json_encode|e)\s*\(',
        'path': r'\b(?:basename|realpath)\s*\(',
        'redirect': r'\b(?:wp_validate_redirect|wp_safe_redirect)\s*\(',
        'ssrf': r'FILTER_VALIDATE_URL',
    },
    func_rxs=[r'\bfunction\s*(?P<name>\w*)\s*\((?P<params>[^)]*)\)\s*(?::\s*[\w?|\\]+)?\s*\{?\s*$'],
    request_param_rx=r'\bRequest\s+\$\w+',
    route_hint_rx=r'\b(?:return\s+(?:response|view|redirect)|echo|json_encode|header)\b',
    param_rx=r'(?:(?P<type>\??\w+)\s+)?\$(?P<name>\w+)',
    skip_param_rx=r'^(?:Request|[A-Z]\w*Request|Response|Closure|Authenticatable)$',
    load_rx=r'(?:::|->)(?:find|findOrFail|findOneBy|findById|getById|firstWhere)\s*\(',
    principal_rx=r'\$request->user\s*\(|\bAuth::(?:user|id|check)\s*\(|\bauth\(\)->(?:user|id)|\$this->getUser\s*\(|\$_SESSION\[|\$currentUser|\$this->user\b|\$user->id|\bAuth::guard',
    file_principal_rx=r"->middleware\(\s*\[?\s*['\"]auth|\$this->middleware\(\s*['\"]auth|#\[IsGranted|@IsGranted|denyAccessUnlessGranted",
    write_rx=r'->(?:save|update|delete|create|insert|forceDelete|fill)\s*\(|::(?:create|insert|destroy|update)\s*\(',
    sinks=[
        S('sql', r'\b(?:mysqli_query|mysql_query|pg_query|sqlite_query|mysqli_multi_query|mysqli_real_query)\s*\(|->(?:query|exec|prepare|rawQuery|statement|unprepared|multi_query|real_query)\s*\(|\bDB::(?:select|statement|raw|unprepared|insert|update|delete)\s*\(|->(?:whereRaw|orderByRaw|selectRaw|havingRaw|groupByRaw|fromRaw)\s*\(', arg='sqlarg'),
        S('cmd', r'\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(', arg=0),
        S('eval', r'\b(?:eval|assert|create_function)\s*\(|\bpreg_replace\s*\(\s*[^,]*[\'"]/[^/]*/e', always=True),
        S('eval', r'\b(?:call_user_func|call_user_func_array)\s*\('),
        S('pickle', r'\bunserialize\s*\(|\byaml_parse\s*\(', always=True),
        S('path', r'\b(?:include|include_once|require|require_once)\b\s*\(?|\b(?:file_get_contents|fopen|readfile|file|unlink|file_put_contents|copy|rename|mkdir|move_uploaded_file|highlight_file|show_source|fpassthru|opendir|scandir|file_exists|is_file|simplexml_load_file)\s*\(', guard=True, arg='all'),
        S('ssrf', r'\bcurl_setopt\s*\(\s*[^,]+,\s*CURLOPT_URL\s*,|\bcurl_init\s*\(|\bget_headers\s*\(|->(?:get|post|request)\s*\(\s*\$', arg='all'),
        S('redirect', r'\bheader\s*\(\s*""\s*\.|\bredirect\s*\(|\bRedirect::(?:to|away)\s*\(|->redirect\s*\('),
        S('xss', r'\b(?:echo|print)\b|\bprintf\s*\(', arg='all', confidence='high'),
        S('xxe', r'\b(?:simplexml_load_string|simplexml_load_file|DOMDocument)\b', always=True, arg='all', window_skip=r'LIBXML_NONET|libxml_disable_entity_loader\s*\(\s*true|LIBXML_NOENT'),
        S('massassign', r'(?:::create|->fill|->update|->create|->forceFill|::insert)\s*\(', arg='all', require=r'request->all\s*\(|\$_(?:POST|REQUEST)\b|request->input\s*\(\s*\)', massassign=True),
        S('ssti', r'->(?:render|createTemplate)\s*\(', arg=0, confidence='medium'),
    ],
    path_guard_rx=r'realpath|basename|str_starts_with|strpos\s*\([^)]*\)\s*===?\s*0|in_array\s*\(',
    lexical=[
        L('random', SENS + r'\w*\s*=\s*[^;]*\b(?:rand|mt_rand|uniqid|lcg_value|str_shuffle|shuffle|array_rand)\s*\(', 'rand()/mt_rand()/uniqid() are predictable; use random_bytes() or random_int().'),
        L('timing', timing_rx(), 'A secret is compared with ==; use hash_equals().'),
    ],
    lexical_raw=[
        *secret_rules(assign_ops=r'(?:=|=>)'),
        L('secret', r'\bdefine\s*\(\s*[\'"]\w*(?:PASSWORD|SECRET|API_?KEY|TOKEN|PRIVATE_KEY)\w*[\'"]\s*,\s*[\'"][^\'"\s]{4,}[\'"]', 'A credential is defined as a constant in source.'),
        L('hash', r'(?<![\w$>:])(?:md5|sha1|crc32)\s*\(', 'MD5/SHA-1 are broken for security use (passwords: use password_hash).'),
        L('tls', r'CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)|[\'"]verify[\'"]\s*=>\s*false|verify_peer[\'"]?\s*(?:=>|=)\s*(?:false|0)|verify_peer_name[\'"]?\s*(?:=>|=)\s*(?:false|0)', 'Certificate verification is turned off.'),
        L('debug', r'ini_set\s*\(\s*[\'"]display_errors[\'"]\s*,\s*[\'"]?(?:1|On|true)|[\'"]debug[\'"]\s*=>\s*true|APP_DEBUG\s*=\s*true', 'Errors/debug output are shown to users.'),
        L('cors', r'Access-Control-Allow-Origin\s*:\s*\*', 'Any website can read responses.'),
        L('cookie', r'[\'"]httponly[\'"]\s*=>\s*false|[\'"]secure[\'"]\s*=>\s*false', 'The cookie is created without HttpOnly or Secure.'),
        L('crypto', r'\bmcrypt_\w+|MCRYPT_(?:DES|RIJNDAEL|3DES)|openssl_encrypt\s*\([^)]*[\'"](?:des|rc4|aes-\d+-ecb)', 'Obsolete or unauthenticated cipher / mode.'),
        L('keysize', r'private_key_bits[\'"]?\s*=>\s*(?:512|768|1024)\b', 'RSA key shorter than 2048 bits.'),
        L('infoleak', r'(?:echo|print|die|exit)\s*\(?[^;]*(?:\$\w+->getMessage\s*\(\)|getTraceAsString\s*\(\)|mysqli_error\s*\(|mysql_error\s*\(|pg_last_error\s*\()', 'Internal error details are shown to the user.'),
        L('jwt', r'JWT::decode\s*\([^)]*\[\s*[\'"]none[\'"]', 'The token is accepted without a signature.'),
    ],
)

# ------------------------------------------------------------------------------------------------------------
RUBY = spec(
    source_rx=r'\bparams\s*\[|\bparams\.(?:require|permit|fetch|to_unsafe_h|dig|to_h)\b|(?<![\w.])params\b(?!\s*[=\[])|\brequest\.(?:params|body|headers|env|cookies|query_parameters|raw_post|GET|POST)\b|\bcookies\s*\[|\bARGV\b|\bSTDIN\b|(?<![\w.])gets\b',
    numeric_rx=r'\.to_i\b|\.to_f\b|\bInteger\s*\(|\bFloat\s*\(|\.to_d\b|\.to_r\b|\bBigDecimal\s*\(',
    numeric_type_rx=r'^$',
    sanitizers={
        'sql': r'\bsanitize_sql\w*\s*\(|connection\.quote\s*\(|\.quote\s*\(',
        'xss': r'\b(?:h|html_escape|sanitize|escape_javascript|j)\s*\(|ERB::Util\.h|CGI\.escapeHTML|\.to_json\b|\bstrip_tags\b',
        'cmd': r'Shellwords\.(?:escape|shellescape)|\.shellescape\b|\bShellwords\b',
        'path': r'File\.basename\s*\(|sanitize_filename',
        'redirect': r'only_path|_path\b|_url\b|allow_other_host\s*:\s*false',
        'massassign': r'\.permit\s*\(|\.require\s*\(|_params\b|slice\s*\(|except\s*\(',
    },
    func_rxs=[],
    file_handler_rx=r'ApplicationController|ActionController|Sinatra::Base|Grape::API|< Rails|\bget\s+[\'"]|\bpost\s+[\'"]',
    route_hint_rx=r'\b(?:render|redirect_to|head|respond_to|halt|json)\b',
    load_rx=r'\b(?:find|find_by|find_by!|find_by_id|find_by_\w+|find_or_initialize_by|take|take!)\b\s*\(?',
    principal_rx=r'\bcurrent_user\b|\bcurrent_account\b|\bsession\[:user_id\]|\bwarden\.user|\bdoorkeeper_token|\bcurrent_member\b|\bcurrent_admin\b|\bcurrent_customer\b',
    file_principal_rx=r'before_action\s+:authenticate\w*|before_filter\s+:authenticate\w*|before_action\s+:require_login|before_action\s+:authorize|use\s+Warden|use\s+Rack::Auth|helpers\s+do[\s\S]*current_user',
    file_admin_rx=r'load_and_authorize_resource|authorize_resource|verify_authorized|after_action\s+:verify_authorized|include\s+Pundit',
    write_rx=r'\.(?:save!?|update!?|update_attribute|update_attributes!?|destroy!?|delete|create!?|update_all|delete_all|increment!|decrement!)\b',
    sinks=[
        S('sql', r'\.(?:where|find_by_sql|execute|exec_query|select_all|select_one|select_value|from|joins|order|group|having|pluck|update_all|delete_all|exists\?|count_by_sql|select|reorder|lock)\b\s*\(?', strict=True),
        S('cmd', r'(?<![\w.:])(?:system|exec|spawn)\b\s*\(?|\bOpen3\.(?:capture2e?|capture3|popen\w*|pipeline\w*)\s*\(|\bIO\.popen\s*\(|\bKernel\.(?:system|exec|spawn|open)\s*\(|\bPTY\.spawn\s*\(', arg='all', list_form_safe=True),
        S('eval', r'(?<![\w.:])(?:eval|instance_eval|class_eval|module_eval)\b\s*\(?', always=True),
        S('eval', r'\.(?:send|public_send|constantize|safe_constantize)\b\s*\(?', arg=0, confidence='medium'),
        S('pickle', r'\bMarshal\.(?:load|restore)\s*\(|\bYAML\.(?:load|unsafe_load|load_file)\s*\(|\bPsych\.(?:load|unsafe_load)\s*\(|\bOj\.load\s*\(', always=True, arg='all'),
        S('path', r'\bFile\.(?:open|read|write|delete|readlines|foreach|new|binread|join|expand_path)\s*\(|\bIO\.(?:read|readlines|foreach)\s*\(|\bDir\.(?:glob|entries)\s*\(|\bFileUtils\.\w+\s*\(|\bsend_file\b\s*\(?|\brender\s+file\s*(?::|=>)', arg='all', guard=True),
        S('ssrf', r'\bNet::HTTP\.(?:get|get_response|post|start|new|get_print|post_form)\s*\(|\bURI\.open\s*\(|\bHTTParty\.(?:get|post|put|delete)\s*\(|\bRestClient\.(?:get|post|put|delete)\s*\(|\bFaraday\.(?:get|post)\s*\(|\bTyphoeus\.(?:get|post)\s*\(|\bopen\s*\(\s*(?:params|url|uri)', arg='all'),
        S('sql', r'\.(?:find_by!?|find_or_create_by|find_or_initialize_by)\b\s*\(?', strict=True, dynamic_only=True),
        S('redirect', r'\bredirect_to\b\s*\(?'),
        S('xss', r'\braw\s*\(|\brender\s+html\s*(?::|=>)|\bsafe_join\s*\(', arg='all'),
        S('xss', r'\.html_safe\b', before=True),
        S('ssti', r'\bERB\.new\s*\(|\brender\s+inline\s*(?::|=>)', arg='all'),
        S('massassign', r'\.(?:create!?|new|update!?|update_attributes!?|assign_attributes|insert_all|upsert)\s*\(', arg='all', massassign=True, confidence='medium'),
    ],
    path_guard_rx=r'start_with\?|File\.realpath|Pathname\(.*\)\.cleanpath|expand_path\([^)]*\)\.start_with',
    lexical=[
        L('random', SENS + r'\w*\s*=\s*[^\n]*\b(?:rand\s*\(|Random\.rand|Kernel\.rand|\.shuffle\b|\.sample\b)', 'rand()/Random are predictable; use SecureRandom.'),
        L('timing', timing_rx(), 'A secret is compared with ==; use ActiveSupport::SecurityUtils.secure_compare.'),
        L('massassign', r'\.permit!', 'permit! allows every parameter through.'),
    ],
    lexical_raw=[
        *secret_rules(assign_ops=r'(?:=|:|=>)'),
        L('hash', r'\b(?:OpenSSL::)?Digest::(?:MD5|SHA1)\b|Digest\.new\s*\(\s*[\'"](?:md5|sha1)', 'MD5/SHA-1 are broken for security use.'),
        L('tls', r'VERIFY_NONE|verify\s*:\s*false|ssl_verify\s*:\s*false|verify_ssl\s*[:=]\s*false', 'Certificate verification is turned off.'),
        L('csrf', r'skip_before_action\s+:verify_authenticity_token|protect_from_forgery\s+with:\s*:null_session|skip_forgery_protection|allow_forgery_protection\s*=\s*false', 'CSRF protection is disabled.'),
        L('cookie', r'httponly\s*:\s*false|secure\s*:\s*false', 'The cookie is created without HttpOnly or Secure.'),
        L('cors', r'origins\s+[\'"]\*[\'"]|Access-Control-Allow-Origin[\'"]\]\s*=\s*[\'"]\*', 'Any website can call this API from a browser.'),
        L('debug', r'consider_all_requests_local\s*=\s*true|config\.debug\s*=\s*true', 'Detailed errors are shown to users.'),
        L('jwt', r'JWT\.decode\s*\([^,]+,\s*nil\s*,\s*false', 'The token is decoded without verifying its signature.'),
        L('crypto', r'OpenSSL::Cipher(?:::|\.new\s*\(\s*[\'"])(?:DES|RC4|AES-?\d+-?ECB|BF)', 'Obsolete or unauthenticated cipher / mode.'),
        L('infoleak', r'render\s+(?:json|plain|text)\s*[:=>]+[^\n]*\be(?:xception|rror)?\.(?:message|backtrace)', 'The exception message is returned to the client.'),
    ],
)

# ------------------------------------------------------------------------------------------------------------
CSHARP = spec(
    source_rx=r'\bRequest\.(?:Query|Form|Headers|Cookies|QueryString|Params|Body|RouteValues)\b|\bRequest\[|\bConsole\.ReadLine\s*\(|\bargs\[',
    numeric_rx=r'\b(?:int|long|double|decimal|float|Guid|Convert\.To(?:Int32|Int64|Double|Decimal)|int\.Parse|long\.Parse|decimal\.Parse|double\.Parse|Guid\.Parse|int\.TryParse|Guid\.TryParse)\s*\(',
    numeric_type_rx=r'^(?:int|long|short|uint|ulong|decimal|double|float|bool|Guid|DateTime|int\?|long\?|decimal\?|Guid\?|double\?|bool\?)$',
    sanitizers={
        'xss': r'\b(?:HtmlEncoder\.Default\.Encode|WebUtility\.HtmlEncode|HttpUtility\.HtmlEncode|Encode|AntiXss\.\w+|Sanitize|HtmlSanitizer)\s*\(',
        'path': r'\bPath\.GetFileName\s*\(',
        'redirect': r'\bUrl\.IsLocalUrl\s*\(',
        'sql': r'\bSqlParameter\b',
    },
    func_rxs=[
        r'(?:(?:public|private|protected|internal|static|async|override|virtual|sealed|extern)\s+)+(?:[\w<>\[\]?,.]+\s+)+(?P<name>\w+)\s*\((?P<params>[^;{}]*)\)\s*(?:where\s+[^{]+)?\{?\s*$',
        r'\((?P<params>[^()]*)\)\s*=>\s*\{?\s*$',
    ],
    route_rx=r'\[(?:Http)(?P<method>Get|Post|Put|Patch|Delete)\b|\bapp\.Map(?P<method2>Get|Post|Put|Delete|Patch)\s*\(|\[Route\b',
    route_hint_rx=r'\b(?:return\s+(?:Ok|NotFound|BadRequest|View|Json|Content|Redirect|StatusCode)|IActionResult|ActionResult|Results\.)\b',
    param_rx=r'(?:\[From(?:Query|Body|Route|Form|Header)(?:\([^)]*\))?\]\s*)?(?P<type>[\w<>\[\]?,.]+)\s+(?P<name>\w+)\s*(?=[,)=])',
    skip_param_rx=r'^(?:CancellationToken|ILogger\S*|I[A-Z]\w+|\w+DbContext|\w+Context|HttpContext|HttpRequest|HttpResponse|ClaimsPrincipal|IConfiguration|string\[\])$',
    load_rx=r'\.(?:Find|FindAsync|FirstOrDefault|FirstOrDefaultAsync|SingleOrDefault|SingleOrDefaultAsync|GetById|GetByIdAsync|First|Single|FirstAsync|SingleAsync|GetOrder\w*|LoadAsync)\s*\(',
    principal_rx=r'\bUser\.(?:Identity|FindFirst|Claims|IsInRole|GetUserId|FindFirstValue)|\bClaimsPrincipal\b|\bHttpContext\.User\b|\bGetUserId\s*\(|\bcurrentUser\b|\buserId\b|\bUserId\b|\bGetCurrentUser',
    file_principal_rx=r'\[Authorize\b|RequireAuthorization\s*\(|AddAuthorization|\[Authorize\]',
    write_rx=r'\.(?:Add|AddAsync|Update|Remove|SaveChanges|SaveChangesAsync|Delete\w*|Insert\w*|Create\w*)\s*\(',
    sinks=[
        S('sql', r'\bnew\s+(?:Sql|MySql|Npgsql|Sqlite|OleDb|Odbc|Oracle)\w*Command\s*\(|\.(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlCommand|SqlQuery|Query|QueryAsync|QueryFirst\w*|QuerySingle\w*|Execute|ExecuteAsync|ExecuteScalar|ExecuteReader)\s*\(|\.CommandText\s*=(?!=)'),
        S('cmd', r'\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\s*\(|\.(?:FileName|Arguments)\s*=(?!=)', arg='all'),
        S('eval', r'\bCSharpScript\.(?:EvaluateAsync|RunAsync)\s*\(|\.Compute\s*\(|\bCSharpCodeProvider\b', always=True),
        S('pickle', r'\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\s*\(|TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)', always=True, arg='all'),
        S('path', r'\b(?:File|Directory)\.(?:ReadAllText|ReadAllBytes|ReadAllLines|WriteAllText|WriteAllBytes|Open|OpenRead|OpenWrite|Delete|Create|Copy|Move|AppendAllText|GetFiles|ReadLines)\w*\s*\(|\bnew\s+(?:FileStream|StreamReader|StreamWriter)\s*\(|\bPath\.Combine\s*\(|\bPhysicalFile\s*\(|\bFile\s*\(', arg='all', guard=True),
        S('ssrf', r'\.(?:GetAsync|GetStringAsync|GetByteArrayAsync|GetStreamAsync|PostAsync|PutAsync|SendAsync|DownloadString\w*|DownloadFile\w*|DownloadData\w*)\s*\(|\bnew\s+(?:Uri|HttpRequestMessage)\s*\(|\bWebRequest\.Create\s*\(|\bHttpWebRequest\.Create\s*\(', arg='all'),
        S('redirect', r'(?<![\w])(?:Redirect|RedirectPermanent)\s*\(|\bnew\s+RedirectResult\s*\(|\bResponse\.Redirect\s*\('),
        S('xss', r'\bHtml\.Raw\s*\(|\bnew\s+HtmlString\s*\(|\bResponse\.Write\s*\(|\bContent\s*\(', arg='all'),
        S('xxe', r'\bnew\s+(?:XmlDocument|XmlTextReader)\s*\(', always=True, arg='all', window_skip=r'XmlResolver\s*=\s*null|DtdProcessing\s*=\s*DtdProcessing\.(?:Prohibit|Ignore)'),
        S('massassign', r'\.(?:TryUpdateModelAsync|UpdateModel|SetValues)\s*\(', arg='all', massassign=True, confidence='medium'),
    ],
    path_guard_rx=r'GetFullPath|StartsWith\s*\(|Path\.GetFileName',
    lexical=[
        L('random', SENS + r'\w*\s*=\s*[^;]*\bnew\s+Random\s*\(|' + SENS + r'\w*\s*=\s*[^;]*\bRandom\.Shared', 'System.Random is predictable; use RandomNumberGenerator.'),
        L('timing', timing_rx(), 'A secret is compared with ==; use CryptographicOperations.FixedTimeEquals.'),
    ],
    lexical_raw=[
        *secret_rules(assign_ops='='),
        L('hash', r'\b(?:MD5|SHA1)\.Create\s*\(|\bnew\s+(?:MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)\s*\(|HashAlgorithm\.Create\s*\(\s*"(?:MD5|SHA1)"', 'MD5/SHA-1 are broken for security use.'),
        L('crypto', r'\bnew\s+(?:DES|TripleDES|RC2)CryptoServiceProvider|\b(?:DES|TripleDES|RC2)\.Create\s*\(|CipherMode\.ECB|\bRijndaelManaged\b', 'Obsolete or unauthenticated cipher / mode.'),
        L('tls', r'ServerCertificateValidationCallback\s*[+=]+\s*[^;]*(?:true|=>\s*true)|DangerousAcceptAnyServerCertificateValidator|ServerCertificateCustomValidationCallback\s*=\s*[^;]*true|CheckCertificateRevocationList\s*=\s*false', 'Certificate validation is disabled.'),
        L('cors', r'\.AllowAnyOrigin\s*\(\s*\)', 'Any website can call this API from a browser.'),
        L('csrf', r'\[IgnoreAntiforgeryToken|\[AutoValidateAntiforgeryToken\]\s*//\s*off', 'Anti-forgery validation is skipped.'),
        L('cookie', r'HttpOnly\s*=\s*false|Secure\s*=\s*false|SecurePolicy\s*=\s*CookieSecurePolicy\.None', 'The cookie is created without HttpOnly or Secure.'),
        L('debug', r'\.UseDeveloperExceptionPage\s*\(\s*\)', 'The developer exception page shows stack traces to users; make sure it is only used in Development.'),
        L('jwt', r'ValidateIssuerSigningKey\s*=\s*false|ValidateLifetime\s*=\s*false|RequireSignedTokens\s*=\s*false|SignatureValidator\s*=\s*\(', 'The token signature or lifetime is not validated.'),
        L('infoleak', r'(?:return|Content|Ok|StatusCode|BadRequest)\b[^;]*\b(?:ex|e|exception)\.(?:Message|StackTrace|ToString\s*\(\))', 'Exception text is sent back to the caller.'),
        L('bindall', r'UseUrls\s*\(\s*"http://\*|"http://0\.0\.0\.0', 'The server listens on every network interface.'),
        L('xxe', r'DtdProcessing\s*=\s*DtdProcessing\.Parse|XmlResolver\s*=\s*new\s+XmlUrlResolver', 'DTD / external entity processing is enabled.'),
    ],
)

# ------------------------------------------------------------------------------------------------------------
C_SRC = r'\bargv\s*\[|\bgetenv\s*\(|\bgets\s*\(|\bfgets\s*\(|\bscanf\s*\(|\bfscanf\s*\(|\brecv\s*\(|\brecvfrom\s*\(|\bgetline\s*\(|\bstd::cin\b|\bgetchar\s*\('
C = spec(
    source_rx=C_SRC,
    numeric_rx=r'\b(?:atoi|atol|strtol|strtoul|strtod|atof)\s*\(',
    numeric_type_rx=r'^$',
    func_rxs=[r'^(?:[\w:*&<>\s]+?[\s*&])(?P<name>\w+)\s*\((?P<params>[^;{}]*)\)\s*(?:const)?\s*\{?\s*$'],
    sanitizers={},
    sinks=[
        S('cmd', r'\b(?:system|popen|_popen|execl|execlp|execle|execv|execvp|execvpe|WinExec|ShellExecute\w*)\s*\(', arg='all'),
        S('path', r'\b(?:fopen|open|freopen|unlink|remove|rename|opendir|stat|access|chdir|mkdir)\s*\(', arg=0),
        S('sql', r'\b(?:sqlite3_exec|mysql_query|mysql_real_query|PQexec)\s*\(', arg='sqlarg'),
    ],
    out_params=[
        (c(r'\b(?:fgets|gets|getline)\s*\('), 0, 'always'),
        (c(r'\b(?:read|recv|recvfrom)\s*\('), 1, 'always'),
        (c(r'\b(?:scanf|fscanf|sscanf)\s*\('), 1, 'always'),
        (c(r'\b(?:strcpy|strncpy|strcat|strncat|memcpy|memmove|sprintf|snprintf|stpcpy)\s*\('), 0, 'prop'),
    ],
    lexical=[
        L('memory', r'\bgets\s*\(', 'gets() cannot limit how much it writes and was removed from the C standard.'),
        L('memory', r'\b(?:strcpy|stpcpy|wcscpy)\s*\(\s*[^,]+,\s*(?!"")[A-Za-z_*&(]', 'strcpy() copies until the source ends, with no check of the destination size.'),
        L('memory', r'\b(?:strcat|wcscat)\s*\(\s*[^,]+,\s*(?!"")[A-Za-z_*&(]', 'strcat() appends without checking the destination size.'),
        L('memory', r'(?<![\w])(?:v?sprintf)\s*\(', 'sprintf() writes without a length limit; use snprintf().'),
        L('fmtstr', r'(?<![\w])printf\s*\(\s*(?!"")[A-Za-z_*][\w\]\[.>*-]*\s*\)', 'The format string of printf() is a variable; "%n"/"%s" in it can read or write memory.'),
        L('fmtstr', r'\b(?:fprintf|dprintf|syslog)\s*\(\s*[^,()]+,\s*(?!"")[A-Za-z_*][\w\]\[.>*-]*\s*\)', 'The format string is a variable; "%n"/"%s" in it can read or write memory.'),
        L('tmp', r'\b(?:tmpnam|tempnam|mktemp)\s*\(', 'These functions return a name, not a file, so another process can create it first (use mkstemp).'),
        L('random', SENS + r'\w*\s*=\s*[^;]*\b(?:rand|random)\s*\(', 'rand() is predictable; read from /dev/urandom or use a CSPRNG.'),
        L('hash', r'\b(?:MD5|SHA1|MD5_Init|SHA1_Init|EVP_md5|EVP_sha1|MD5_Update)\s*\(', 'MD5/SHA-1 are broken for security use.'),
        L('crypto', r'\bDES_\w+\s*\(|\bEVP_des_\w+\s*\(|\bEVP_rc4\s*\(|\bEVP_aes_\d+_ecb\s*\(', 'Obsolete or unauthenticated cipher / mode.'),
    ],
    lexical_raw=[
        L('secret', r'\bchar\s*\*?\s*\w*(?:password|passwd|secret|api_?key|token)\w*\s*(?:\[\s*\d*\s*\])?\s*=\s*"[^"\s]{4,}"', 'A credential is stored as a string literal.'),
        L('tls', r'SSL_CTX_set_verify\s*\([^,]+,\s*SSL_VERIFY_NONE|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*0L?\b', 'Certificate verification is turned off.'),
        L('perm', r'\bchmod\s*\([^,]+,\s*0?(?:777|666|776|667)\s*\)|\bumask\s*\(\s*0\s*\)', 'Files become writable by every user.'),
        L('memory', r'\b(?:scanf|fscanf|sscanf)\s*\(\s*(?:[^,]+,\s*)?"[^"]*%s', 'scanf("%s") has no width limit and overflows the buffer.'),
        L('keysize', r'RSA_generate_key(?:_ex)?\s*\([^,]*,\s*(?:512|768|1024)\b', 'RSA key shorter than 2048 bits.'),
    ],
)

SPECS = {'javascript': JS, 'typescript': TS, 'java': JAVA, 'go': GO, 'php': PHP, 'ruby': RUBY, 'csharp': CSHARP, 'c': C, 'cpp': C}

# ------------------------------------------------------------------------------------------------------------
# Suggested fixed code, by (rule, language) with '*' as the language-independent fallback.
FIXES = {
    ('sql', 'javascript'): "// keep the SQL constant and pass values separately\nconst { rows } = await db.query('SELECT * FROM users WHERE id = $1', [id]);   // pg\n// mysql2: await db.execute('SELECT * FROM users WHERE id = ?', [id])",
    ('sql', 'typescript'): "const { rows } = await db.query('SELECT * FROM users WHERE id = $1', [id]);",
    ('sql', 'java'): 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");\nps.setLong(1, id);\nResultSet rs = ps.executeQuery();',
    ('sql', 'go'): 'row := db.QueryRowContext(ctx, "SELECT * FROM users WHERE id = $1", id)   // placeholders, never fmt.Sprintf / +',
    ('sql', 'php'): '$stmt = $pdo->prepare("SELECT * FROM users WHERE id = :id");\n$stmt->execute([\'id\' => $id]);',
    ('sql', 'ruby'): "User.where('name = ?', params[:name])      # or User.where(name: params[:name])",
    ('sql', 'csharp'): 'var cmd = new SqlCommand("SELECT * FROM Users WHERE Id = @id", conn);\ncmd.Parameters.AddWithValue("@id", id);',
    ('sql', 'c'): 'sqlite3_stmt *st;\nsqlite3_prepare_v2(db, "SELECT * FROM users WHERE id = ?", -1, &st, NULL);\nsqlite3_bind_int(st, 1, id);',
    ('cmd', 'javascript'): "const { execFile } = require('child_process');\nexecFile('convert', [inputFile, outputFile], cb);   // no shell, each value is one argument",
    ('cmd', 'java'): 'new ProcessBuilder("convert", inputFile, outputFile).start();   // arguments as a list, validated against an allow-list',
    ('cmd', 'go'): 'out, err := exec.Command("convert", inputFile, outputFile).Output()   // no "sh -c"; validate inputFile first',
    ('cmd', 'php'): '$out = shell_exec(\'convert \' . escapeshellarg($file));   // or avoid the shell entirely',
    ('cmd', 'ruby'): "system('convert', input_file, output_file)   # array form: no shell",
    ('cmd', 'csharp'): 'var psi = new ProcessStartInfo("convert") { UseShellExecute = false };\npsi.ArgumentList.Add(inputFile);\npsi.ArgumentList.Add(outputFile);',
    ('cmd', 'c'): 'execv("/usr/bin/convert", (char *const[]){"convert", input, output, NULL});   // no shell',
    ('eval', 'javascript'): "const value = JSON.parse(text);   // data, not code; use a real expression parser for formulas",
    ('eval', 'php'): '// replace eval() with a dispatch table\n$ops = [\'add\' => fn($a,$b) => $a + $b];\n$result = $ops[$name]($a, $b);',
    ('eval', 'ruby'): '# use an allow-list instead of eval/send\nALLOWED = { "add" => :+ }\nresult = a.public_send(ALLOWED.fetch(op), b)',
    ('xss', 'javascript'): "el.textContent = userValue;          // text, not HTML\n// if HTML is required: el.innerHTML = DOMPurify.sanitize(userValue);",
    ('xss', 'php'): "echo htmlspecialchars($value, ENT_QUOTES, 'UTF-8');",
    ('xss', 'java'): 'response.getWriter().print(org.springframework.web.util.HtmlUtils.htmlEscape(value));',
    ('xss', 'ruby'): "<%= h(value) %>     # or just <%= value %>; drop raw / html_safe on user data",
    ('xss', 'csharp'): '@Html.Encode(value)    // or plain @value in Razor, which encodes by default; avoid Html.Raw on user data',
    ('xss', 'go'): 'fmt.Fprint(w, html.EscapeString(value))   // or use html/template, which escapes automatically',
    ('path', 'javascript'): "const base = path.resolve('/srv/files');\nconst target = path.resolve(base, userName);\nif (!target.startsWith(base + path.sep)) throw new Error('bad path');",
    ('path', 'java'): 'Path base = Paths.get("/srv/files").toRealPath();\nPath target = base.resolve(name).normalize();\nif (!target.startsWith(base)) throw new SecurityException("bad path");',
    ('path', 'go'): 'base, _ := filepath.Abs("/srv/files")\ntarget := filepath.Join(base, filepath.Base(name))\nif !strings.HasPrefix(target, base+string(os.PathSeparator)) { http.Error(w, "bad path", 400); return }',
    ('path', 'php'): '$base = realpath(\'/srv/files\');\n$target = realpath($base . \'/\' . basename($name));\nif ($target === false || strpos($target, $base) !== 0) { http_response_code(400); exit; }',
    ('path', 'ruby'): "target = File.expand_path(File.join(BASE, File.basename(name)))\nhalt 400 unless target.start_with?(BASE + '/')",
    ('path', 'csharp'): 'var full = Path.GetFullPath(Path.Combine(baseDir, Path.GetFileName(name)));\nif (!full.StartsWith(baseDir + Path.DirectorySeparatorChar)) return BadRequest();',
    ('ssrf', '*'): '// allow-list the host before requesting, require https, block redirects and private IP ranges\nconst ALLOWED = new Set(["api.example.com"]);\nconst u = new URL(url);\nif (u.protocol !== "https:" || !ALLOWED.has(u.hostname)) throw new Error("host not allowed");',
    ('redirect', '*'): '// redirect only to local paths or a fixed allow-list\nif (!target.startsWith("/") || target.startsWith("//")) target = "/";',
    ('secret', '*'): 'Read it from the environment or a secret manager (process.env.X / System.getenv / os.Getenv / $_ENV / ENV.fetch), and rotate the exposed value.',
    ('secret', 'javascript'): "const apiKey = process.env.API_KEY;   // rotate the exposed key",
    ('secret', 'java'): 'String apiKey = System.getenv("API_KEY");   // rotate the exposed key',
    ('secret', 'go'): 'apiKey := os.Getenv("API_KEY")   // rotate the exposed key',
    ('secret', 'php'): "$apiKey = getenv('API_KEY');   // rotate the exposed key",
    ('secret', 'ruby'): "api_key = ENV.fetch('API_KEY')   # rotate the exposed key",
    ('secret', 'csharp'): 'var apiKey = Environment.GetEnvironmentVariable("API_KEY");   // rotate the exposed key',
    ('hash', 'javascript'): "crypto.createHash('sha256').update(data).digest('hex')   // passwords: bcrypt / argon2 / scrypt",
    ('hash', 'java'): 'MessageDigest.getInstance("SHA-256")   // passwords: BCryptPasswordEncoder / Argon2',
    ('hash', 'go'): 'sha256.Sum256(data)   // passwords: golang.org/x/crypto/bcrypt',
    ('hash', 'php'): "hash('sha256', $data);   // passwords: password_hash($pw, PASSWORD_DEFAULT)",
    ('hash', 'ruby'): 'Digest::SHA256.hexdigest(data)   # passwords: BCrypt::Password.create(pw)',
    ('hash', 'csharp'): 'SHA256.Create()   // passwords: Rfc2898DeriveBytes.Pbkdf2 / BCrypt.Net',
    ('tls', 'javascript'): '// remove rejectUnauthorized:false. For a private CA: new https.Agent({ ca: fs.readFileSync("ca.pem") })',
    ('tls', 'go'): '// remove InsecureSkipVerify. For a private CA: pool := x509.NewCertPool(); pool.AppendCertsFromPEM(pem); &tls.Config{RootCAs: pool}',
    ('tls', 'java'): '// use the default HostnameVerifier / TrustManager; for a private CA load it into a KeyStore',
    ('tls', '*'): 'Keep certificate and hostname verification on. For a private CA, trust that CA explicitly instead of disabling checks.',
    ('random', 'javascript'): "const token = require('crypto').randomBytes(32).toString('hex');",
    ('random', 'java'): 'byte[] b = new byte[32]; new SecureRandom().nextBytes(b);',
    ('random', 'go'): 'b := make([]byte, 32); crypto_rand.Read(b)   // import crypto_rand "crypto/rand"',
    ('random', 'php'): "$token = bin2hex(random_bytes(32));",
    ('random', 'ruby'): 'token = SecureRandom.hex(32)',
    ('random', 'csharp'): 'var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));',
    ('cors', 'javascript'): "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));",
    ('cors', 'java'): '@CrossOrigin(origins = "https://app.example.com")',
    ('cors', 'csharp'): 'policy.WithOrigins("https://app.example.com").AllowCredentials();',
    ('cors', '*'): 'List the exact origins that may call the API instead of "*"; never combine "*" or a reflected Origin with credentials.',
    ('cookie', 'javascript'): "res.cookie('session', value, { httpOnly: true, secure: true, sameSite: 'lax' });",
    ('cookie', '*'): 'Set HttpOnly, Secure and SameSite on session cookies.',
    ('csrf', '*'): 'Keep CSRF protection on for cookie-authenticated requests, or use token-based auth (Authorization header) and disable cookies for the API.',
    ('nosql', 'javascript'): "const username = String(req.body.username);   // reject objects such as {\"$ne\": null}\nawait User.findOne({ username });",
    ('massassign', 'javascript'): "const { name, email } = req.body;            // pick only the allowed fields\nawait User.create({ name, email });",
    ('massassign', 'ruby'): 'params.require(:user).permit(:name, :email)   # never permit :role or :admin',
    ('massassign', 'php'): "User::create($request->only(['name', 'email']));   // or $request->validated()",
    ('massassign', 'java'): 'copy only the fields a client may set into a DTO, then map to the entity explicitly',
    ('pickle', 'java'): '// use JSON (Jackson without default typing) or an ObjectInputFilter allow-list:\nois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.dto.*;!*"));',
    ('pickle', 'php'): '$data = json_decode($input, true);   // or unserialize($input, [\'allowed_classes\' => false])',
    ('pickle', 'ruby'): 'data = JSON.parse(input)   # or YAML.safe_load(input)',
    ('pickle', 'csharp'): '// BinaryFormatter is obsolete and unsafe: use System.Text.Json\nvar obj = JsonSerializer.Deserialize<MyDto>(json);',
    ('xxe', 'java'): 'DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
    ('xxe', 'csharp'): 'var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };',
    ('xxe', 'php'): '$dom->loadXML($xml, LIBXML_NONET);   // do not pass LIBXML_NOENT',
    ('timing', 'java'): 'MessageDigest.isEqual(a.getBytes(UTF_8), b.getBytes(UTF_8))',
    ('timing', 'javascript'): "crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))   // lengths must match: compare hashes of both",
    ('timing', 'go'): 'subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1',
    ('timing', 'php'): 'hash_equals($known, $user)',
    ('timing', 'ruby'): 'ActiveSupport::SecurityUtils.secure_compare(a, b)',
    ('timing', 'csharp'): 'CryptographicOperations.FixedTimeEquals(a, b)',
    ('memory', 'c'): 'snprintf(dst, sizeof dst, "%s", src);   // bounded copy; fgets(buf, sizeof buf, stdin) instead of gets',
    ('fmtstr', 'c'): 'printf("%s", user_text);   // the format string must be a literal',
    ('tmp', 'c'): 'int fd = mkstemp(template);   // creates the file atomically',
    ('authzbypass', '*'): 'role = session.user.role   // from the server-side session or a verified token, never from req.query / req.body\nif (role !== "admin") return res.sendStatus(403);',
    ('upload', '*'): 'ext = lowercase(extension(file.name)); if ext not in {".png", ".jpg", ".pdf"}: reject\nstore as <random-uuid>.<ext> outside the web root; check size and content type',
    ('price', '*'): 'const product = await Product.findById(req.body.productId);   // price comes from the database\nconst qty = Number(req.body.quantity);\nif (!Number.isInteger(qty) || qty < 1 || qty > 100) return res.sendStatus(400);\nconst total = product.price * qty;',
    ('jwt', '*'): 'Verify the signature with a fixed, explicit algorithm list and check exp/aud/iss; never accept alg "none".',
    ('crypto', '*'): 'Use AES-256-GCM (authenticated encryption) with a random nonce per message; avoid DES/RC4/ECB.',
    ('keysize', '*'): 'Use RSA 2048+ (3072 preferred) or an elliptic curve such as P-256 / Ed25519.',
    ('infoleak', '*'): 'Log the exception on the server and return a generic message with a request id.',
    ('debug', '*'): 'Turn debug/developer error pages off outside local development.',
    ('bindall', '*'): 'Bind to 127.0.0.1 and put a reverse proxy or firewall in front, unless the service must be public.',
    ('bola', 'javascript'): "const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });   // owner is part of the query\nif (!order) return res.sendStatus(404);",
    ('bola', 'java'): 'Order order = orders.findByIdAndUserId(id, principal.getId())      // owner is part of the query\n    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));',
    ('bola', 'go'): 'if err := db.Where("id = ? AND user_id = ?", id, user.ID).First(&order).Error; err != nil {\n    http.NotFound(w, r); return\n}',
    ('bola', 'php'): '$order = Order::where(\'id\', $id)->where(\'user_id\', $request->user()->id)->firstOrFail();',
    ('bola', 'ruby'): 'order = current_user.orders.find(params[:id])   # scoped to the owner; raises RecordNotFound otherwise',
    ('bola', 'csharp'): 'var order = await db.Orders.FirstOrDefaultAsync(o => o.Id == id && o.UserId == userId);\nif (order == null) return NotFound();',
    ('noauth', 'javascript'): "router.post('/orders/:id/refund', requireAuth, handler);   // add an authentication middleware, then check ownership",
    ('noauth', 'java'): '@PreAuthorize("isAuthenticated()")   // then check the record belongs to the caller',
    ('noauth', 'csharp'): '[Authorize]   // on the controller or action, then check ownership',
    ('noauth', 'ruby'): 'before_action :authenticate_user!',
    ('noauth', 'php'): "Route::post('/orders/{id}/refund', ...)->middleware('auth');",
    ('noauth', 'go'): 'mux.Handle("/orders/", AuthMiddleware(handler))   // then check ownership',
    ('amount', 'javascript'): "const limit = order.total - order.refundedTotal;       // server-side value\nconst amount = req.body.amount ?? limit;\nif (!(amount > 0 && amount <= limit)) return res.status(400).json({ error: 'invalid amount' });",
    ('amount', 'java'): 'BigDecimal limit = order.getTotal().subtract(order.getRefundedTotal());\nBigDecimal amount = req.getAmount() != null ? req.getAmount() : limit;\nif (amount.signum() <= 0 || amount.compareTo(limit) > 0) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);',
    ('amount', 'go'): 'limit := order.Total - order.RefundedTotal\nif amount <= 0 || amount > limit { http.Error(w, "invalid amount", 400); return }',
    ('amount', 'php'): '$limit = $order->total - $order->refunded_total;\n$amount = $request->input(\'amount\', $limit);\nif ($amount <= 0 || $amount > $limit) abort(400);',
    ('amount', 'ruby'): 'limit = order.total - order.refunded_total\namount = (params[:amount] || limit).to_d\nhalt 400 unless amount.positive? && amount <= limit',
    ('amount', 'csharp'): 'var limit = order.Total - order.RefundedTotal;\nvar amount = req.Amount ?? limit;\nif (amount <= 0 || amount > limit) return BadRequest();',
    ('race', 'javascript'): "// claim the state change atomically and continue only if this request won\nconst r = await Order.updateOne({ _id: id, status: 'delivered' }, { $set: { status: 'refunded' } });\nif (r.modifiedCount !== 1) return res.status(409).json({ error: 'already processed' });\nawait wallet.credit(userId, amount);   // runs once",
    ('race', 'java'): '@Transactional\nint n = orders.markRefundedIfDelivered(id);   // UPDATE orders SET status=\'REFUNDED\' WHERE id=? AND status=\'DELIVERED\'\nif (n != 1) throw new ResponseStatusException(HttpStatus.CONFLICT);\nwallet.credit(userId, amount);',
    ('race', 'go'): 'res, _ := db.ExecContext(ctx, "UPDATE orders SET status=\'refunded\' WHERE id=$1 AND status=\'delivered\'", id)\nif n, _ := res.RowsAffected(); n != 1 { http.Error(w, "already processed", 409); return }',
    ('race', 'php'): "$n = Order::where('id', $id)->where('status', 'delivered')->update(['status' => 'refunded']);\nif ($n !== 1) abort(409);\n// credit the wallet only after the atomic update succeeded",
    ('race', 'ruby'): "updated = Order.where(id: id, status: 'delivered').update_all(status: 'refunded')\nhalt 409 unless updated == 1\n# credit the wallet only now",
    ('race', 'csharp'): 'var n = await db.Orders.Where(o => o.Id == id && o.Status == "delivered")\n    .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, "refunded"));\nif (n != 1) return Conflict();',
}
