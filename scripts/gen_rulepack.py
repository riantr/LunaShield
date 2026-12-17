#!/usr/bin/env python3
"""Generate the official rule pack (88 rules) and fixtures.

One-off authoring helper: the generated `rules.json` and fixtures are the
committed source of truth, this script only makes it feasible to write 88 rules
plus fixture files without copy-paste drift. Re-run after editing the table.

Usage:
    python3 scripts/gen_rulepack.py            # write files
    python3 scripts/gen_rulepack.py --check    # verify files are up to date
"""

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACK = ROOT / "rulepacks" / "official"
FIXTURES = ROOT / "tests" / "fixtures"

# --- query shapes -----------------------------------------------------------
JS_CALL_ARG = '(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call'
JS_CALL_PROP = '(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @prop) arguments: (arguments . (_) @arg)) @call'
JS_CALL_PROP_NOARG = '(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @prop)) @call'
JS_NEW = '(new_expression constructor: (identifier) @ctor arguments: (arguments . (_) @arg)) @call'
JS_MEMBER_ASSIGN = '(assignment_expression left: (member_expression property: (property_identifier) @prop) right: (_) @val) @assign'
JS_VAR_STR = '(variable_declarator name: (identifier) @name value: (string) @val) @decl'
TS_AS = '(as_expression (predefined_type) @t) @cast'
TSX_ATTR = '(jsx_attribute (property_identifier) @name) @attr'
TSX_ATTR_STR = '(jsx_attribute (property_identifier) @name (string) @val) @attr'
PY_CALL = '(call function: (identifier) @callee arguments: (argument_list . (_) @arg)) @call'
PY_METHOD = '(call function: (attribute object: (identifier) @obj attribute: (identifier) @prop) arguments: (argument_list . (_) @arg)) @call'
# PY009 -- weak MD5.
#
# The receiver is bound to the module that actually PROVIDES md5, so a method
# of the user's own class that happens to be called `md5` is no longer
# reported. The binding goes through the CALL's own text, which keeps `@prop`
# the first declared capture -- and the primary capture is the first one -- so
# the snippet stays `md5` instead of drifting to the receiver.
#
# The predicate sits INSIDE the capture list. That is the only form the
# runtime enforces: written as a sibling of the pattern, as in
#   (call ...) @call (#match? @call "...")
# it is silently ignored and the rule reports every `.md5` call again.
PY009_MD5 = (
    '((call function: (attribute attribute: (identifier) @prop)'
    ' arguments: (argument_list) @args) @call'
    ' (#match? @call "^hashlib[.]md5"))'
)

# The negative cases that PY009 must NOT report: a different algorithm, the
# explicit `usedforsecurity=False` opt-out, and a receiver that is not the
# hashlib module.
PY009_NEGATIVE = (
    "hashlib.sha256(data)\n"
    "hashlib.md5(data, usedforsecurity=False)\n"
    "class Digest:\n"
    "    def md5(self, data):\n"
    "        return data\n"
    "\n"
    "Digest().md5(data)\n"
)

# PY010 -- `assert` used as a security check.
#
# The condition is an OR over security-ish tokens. The host-side predicates
# are ANDed, so an OR cannot be expressed with them; the native `#match?`
# carries a regex, and a regex carries the alternation.
#
# The token list is a WORD LIST, not a semantic judgement: `user.is_admin` is
# a security check, a float tolerance is not. An authorization assert that
# mentions none of these words is NOT reported -- the README states that
# boundary instead of pretending the rule understands the program.
PY010_ASSERT_SECURITY = (
    '((assert_statement) @stmt'
    ' (#match? @stmt "(?i)(admin|auth|permission|role|token|credential|acl|csrf)"))'
)

# The negative cases that PY010 must NOT report: a real check written without
# `assert`, and four asserts about numbers and counts.
PY010_NEGATIVE = (
    "if not user.is_admin:\n"
    "    raise PermissionError()\n"
    "assert abs(qte - 0.99) < 1e-12\n"
    "assert len(coefs) == len(ses) and len(coefs) >= 1\n"
    "assert t.count(old_seeds) == 1, 'not found uniquely'\n"
    "assert total == 3\n"
)
PY_KWARG_TRUE = '(keyword_argument name: (identifier) @kw value: (true) @val) @arg'
PY_KWARG_FALSE = '(keyword_argument name: (identifier) @kw value: (false) @val) @arg'
PY_ASSIGN_STR = '(assignment left: (identifier) @name right: (_) @val) @assign'
JAVA_CALL = '(method_invocation name: (identifier) @name arguments: (argument_list . (_) @arg)) @call'
JAVA_CALL_PLAIN = '(method_invocation name: (identifier) @name) @call'
JAVA_NEW = '(object_creation_expression type: (type_identifier) @t arguments: (argument_list . (_) @arg)) @new'
JAVA_LOCAL_STR = '(local_variable_declaration declarator: (variable_declarator name: (identifier) @name value: (string_literal) @val)) @decl'
JSON_PAIR_STR = '(pair key: (string) @key value: (string) @val) @pair'
JSON_PAIR_TRUE = '(pair key: (string) @key value: (true) @val) @pair'
JSON_PAIR_FALSE = '(pair key: (string) @key value: (false) @val) @pair'

# CFG010 -- secret material in a configuration file.
#
# The condition is an OR over the SPELLINGS a secret key takes, and the
# host-side predicates are ANDed and carry no regex, so an OR cannot be
# expressed with them; the native `#match?` carries a regex, and a regex
# carries the alternation. The predicate sits INSIDE the capture list, which
# is the only form the runtime enforces.
#
# MEASURED 2026-12-12 on `riantr/moonbit_openssl@0.1.0`: the rule matched the
# key `master_secret_hex` and nothing else, so the same file's
# `private_key_hex`, `premaster_hex`, `client_key_hex` and `server_key_hex`
# went unreported -- ten secret-named fields in that one file, one finding.
#
# THE WORD LIST IS A WORD LIST, not a judgement about the value: a key named
# `vaultRef` holds a reference, not a secret, and stays unreported.
#
# THE BOUNDARY IS MEASURED, NOT ASSUMED. The first version of this rule
# matched the word anywhere in the key, and on the 70-tree WorkBuddy corpus
# it reported TWO files it should not have: the NuGet package identifier
# `Microsoft.Extensions.Configuration.UserSecrets`, in
# `MipRmsBridge.csproj.nuget.dgspec.json` and in `project.assets.json`. That
# is a package name, not secret material. The word must be a WORD in the key:
# the characters around it may not be letters. The boundary keeps every
# spelling the corpus has -- `secret`, `SECRET`, `apiKey`, `api_key`,
# `API_KEY`, `PRIVATE_KEY` -- and drops the one that was not a secret.
#
# The case-folding is deliberate: the corpus spells the same word three ways,
# and a rule that only reads the lowercase spelling misses two of them.
JSON_PAIR_SECRET = (
    '((pair key: (string) @key value: (string) @val) @pair'
    ' (#match? @key "(?i)(^|[^a-z])(secret|private[_-]?key|passphrase'
    '|api[_-]?key|access[_-]?key|client[_-]?key|server[_-]?key'
    '|master[_-]?key|premaster)([^a-z]|$)"))'
)

# PY011 / MB011 -- a PEM private key block in SOURCE.
#
# The block is a string, not a configuration key, so it is a different query
# and a different rule: CFG010 looks at a JSON key, this looks at the CONTENT
# of a string in any language. The pattern is the PEM header itself, and the
# negative case is the same shape with a PUBLIC key, so the rule says "a
# private key" and not "a PEM block".
#
# THE HEADER AND THE BODY, NOT THE HEADER ALONE.
#
# The header alone is not key material: it is the CONSTANT every PEM reader
# has.  MEASURED on riantr/moonbit_openssh@0.2.4:
# `src/keyfile/encode.mbt` has
# `pub const MARK_BEGIN : String = "-----BEGIN OPENSSH PRIVATE KEY-----\n"`
# and five more files have the same string.  The rule fired on all six, and
# not one of them was key material -- a rule that cannot tell a marker from a
# key is a rule that gets switched off.
#
# The body is what makes it a key: base64 that FOLLOWS the header.  The body
# is not matched exactly -- it changes with every key -- but the rule can
# require that base64 comes after the header, and that is the difference
# between a marker and a key.
#
# `(?s)` makes `.` match a line ending, so the body may be on the next line.
# The Python fixture has a REAL line ending there; the MoonBit one has the
# two characters `\` and `n`.
#
# WHAT IS NOT DETECTED: a key assembled by CONCATENATION, with the header in
# one literal and the body in another.  The rule reads one literal at a
# time, and a literal that holds only the header is a marker.
PEM_PRIVATE_KEY = (
    '-----BEGIN [A-Z ]*PRIVATE KEY-----(?s).*[A-Za-z0-9+/]{16}'
)
PY_PEM_PRIVATE = (
    '((string) @str'
    ' (#match? @str "' + PEM_PRIVATE_KEY + '"))'
)
MB_PEM_PRIVATE = (
    '((string_literal) @str'
    ' (#match? @str "' + PEM_PRIVATE_KEY + '"))'
)
MB_CALL_PKG = '(apply_expression (qualified_identifier (package_identifier) @pkg (dot_lowercase_identifier) @fn) (arguments . (argument) @arg)) @call'
# MB012 -- the WRITE / DELETE side of the MoonBit `@fs` family.
#
# MB002 names the read family; a path that reaches a write or remove call is a
# different risk (an archive entry overwriting a file the caller chose, a
# delete of an attacker-named path), so it gets its own rule and a higher
# severity. The two method names are an OR, and host-side predicates are ANDed
# with no regex, so the alternation rides in a native `#match?` inside the
# capture list (the only form the runtime enforces -- see PY009).
MB_WRITE_PATH = (
    '((apply_expression (qualified_identifier (package_identifier) @pkg'
    ' (dot_lowercase_identifier) @fn) (arguments . (argument) @arg)) @call'
    ' (#match? @call "[.](write_|remove)"))'
)
MB_RAND_METHOD = '(apply_expression (method_expression (type_name (qualified_type_identifier (package_identifier) @pkg (dot_identifier (dot_uppercase_identifier) @ty))) (lowercase_identifier) @fn) (arguments)) @call'
MB_TLS_VERIFY = '(apply_expression (method_expression (type_name (qualified_type_identifier (package_identifier) @pkg (dot_identifier (dot_uppercase_identifier) @ty))) (lowercase_identifier) @fn) (arguments (argument) (argument (labelled_argument (lowercase_identifier) @label (atomic_expression (literal (boolean_literal) @val)))))) @call'
MB_ENV_LOG = '(apply_expression (qualified_identifier (lowercase_identifier) @fn) (arguments . (argument (apply_expression (qualified_identifier (package_identifier) @pkg (dot_lowercase_identifier) @getter) (arguments . (argument) @key))))) @call'
MB_CONST_STR = '(const_definition (uppercase_identifier) @name (type_annotation) (atomic_expression (literal (string_literal) @str))) @decl'
MB_EXTERN = '(function_definition (external_linkage (string_literal) @lib) (function_identifier) @fn) @decl'
MB_HMAC = '(apply_expression (qualified_identifier (package_identifier) @pkg (dot_lowercase_identifier) @fn) (arguments (argument) (argument) (argument (labelled_argument (lowercase_identifier) @label (constructor_expression (uppercase_identifier) @alg))))) @call'
MB_EMPTY_CATCH = '((try_catch_clause) @catch (#not-match? @catch "=>"))'
CS_INVOKE = '(invocation_expression (member_access_expression) @target (argument_list (argument) @arg)) @call'
GO_CALL = '(call_expression (selector_expression) @target (argument_list . (_) @arg)) @call'
RS_CALL = '(call_expression (scoped_identifier) @target (arguments (_) @arg)) @call'
PHP_CALL = '(function_call_expression (name) @fn (arguments . (argument) @arg)) @call'
C_CALL = '(call_expression function: (identifier) @callee arguments: (argument_list . (_) @arg)) @call'
C_CALL2 = '(call_expression function: (identifier) @callee arguments: (argument_list . (_) @dst . (_) @arg)) @call'
C_CALL_ANY = '(call_expression function: (_) @callee arguments: (argument_list . (_) @arg)) @call'

QUOTE = '"'


def p(kind, capture, value):
    return {"kind": kind, "capture": capture, "value": value}


def cond(capture):
    """Capture text must not be a string literal (starts with a quote)."""
    return p("not_has_prefix", capture, QUOTE)


# --- rule table -------------------------------------------------------------
# (id, language, severity, cwe, owasp, query, predicates, message, positive, negative)
JS_LINE = "// vulnerable: "
JS_SAFE = "// safe: "

RULES = [
    # ---- JavaScript (JS001-JS010) ----
    (
        "JS001", "javascript", "high", [95], ["A03:2021"], JS_CALL_ARG,
        [p("text_equals", "callee", "eval"), cond("arg")],
        "Dynamic code execution via eval()",
        "eval(userInput);",
        "compute(userInput);",
    ),
    (
        "JS002", "javascript", "high", [95], ["A03:2021"], JS_NEW,
        [p("text_equals", "ctor", "Function"), cond("arg")],
        "Dynamic code execution via new Function()",
        "new Function(userInput);",
        "new Widget(userInput);",
    ),
    (
        "JS003", "javascript", "high", [79], ["A03:2021"], JS_MEMBER_ASSIGN,
        [p("text_equals", "prop", "innerHTML"), cond("val")],
        "DOM XSS via innerHTML assignment",
        "element.innerHTML = userInput;",
        "element.textContent = userInput;",
    ),
    (
        "JS004", "javascript", "high", [78], ["A03:2021"], JS_CALL_PROP,
        [p("text_equals", "prop", "exec"), p("contains", "arg", "+")],
        "Command injection via exec() with concatenation",
        'cp.exec("ls " + userInput);',
        'cp.exec("ls");',
    ),
    (
        "JS005", "javascript", "high", [89], ["A03:2021"], JS_CALL_PROP,
        [p("text_equals", "prop", "query"), p("contains", "arg", "+")],
        "SQL injection via query() with concatenation",
        'db.query("SELECT * FROM t WHERE id=" + userId);',
        'db.query("SELECT * FROM t WHERE id = 1");',
    ),
    (
        "JS006", "javascript", "high", [798], ["A02:2021"], JS_VAR_STR,
        [p("text_equals", "name", "apiKey")],
        "Hardcoded API key",
        'const apiKey = "sk-live-0123456789";',
        'const apiKey = process.env.API_KEY;',
    ),
    (
        "JS007", "javascript", "high", [502], ["A08:2021"], JS_CALL_PROP_NOARG,
        [p("text_equals", "obj", "yaml"), p("text_equals", "prop", "load")],
        "Unsafe YAML deserialization",
        "yaml.load(userInput);",
        "yaml.safeLoad(userInput);",
    ),
    (
        "JS008", "javascript", "medium", [338], ["A02:2021"], JS_CALL_PROP_NOARG,
        [p("text_equals", "obj", "Math"), p("text_equals", "prop", "random")],
        "Weak randomness for security-sensitive value",
        "const token = Math.random();",
        "const token = crypto.randomUUID();",
    ),
    (
        "JS009", "javascript", "medium", [1004], ["A05:2021"], JS_MEMBER_ASSIGN,
        [p("text_equals", "prop", "cookie"), p("not_contains", "val", "HttpOnly")],
        "Cookie set without HttpOnly",
        "document.cookie = session;",
        'document.cookie = "session=" + id + "; HttpOnly";',
    ),
    (
        "JS010", "javascript", "high", [22], ["A01:2021"], JS_CALL_PROP,
        [p("text_equals", "obj", "fs"), p("text_equals", "prop", "readFile"), cond("arg")],
        "Path traversal via fs.readFile() with user input",
        "fs.readFile(userInput, cb);",
        'fs.readFile("data/fixed.txt", cb);',
    ),
    # ---- TypeScript (TS001-TS005) ----
    (
        "TS001", "typescript", "medium", [704], ["A03:2021"], TS_AS,
        [p("text_equals", "t", "any")],
        "Type safety bypassed with 'as any'",
        "const cmd = (input as any).exec;",
        "const cmd = (input as string).exec;",
    ),
    (
        "TS002", "typescript", "high", [95], ["A03:2021"], JS_CALL_ARG,
        [p("text_equals", "callee", "eval"), cond("arg")],
        "Dynamic code execution via eval() in TypeScript",
        "eval(payload);",
        "render(payload);",
    ),
    (
        "TS003", "typescript", "high", [78], ["A03:2021"], JS_CALL_PROP,
        [p("text_equals", "prop", "exec"), cond("arg")],
        "Command execution with unvalidated argument",
        "cp.exec(userInput);",
        'cp.exec("ls -l");',
    ),
    (
        "TS004", "typescript", "high", [798], ["A02:2021"], JS_VAR_STR,
        [p("text_equals", "name", "secretToken")],
        "Hardcoded secret token",
        'const secretToken = "tok_9f8e7d6c";',
        'const secretToken = loadFromVault("token");',
    ),
    (
        "TS005", "typescript", "high", [79], ["A03:2021"], JS_MEMBER_ASSIGN,
        [p("text_equals", "prop", "innerHTML"), cond("val")],
        "DOM XSS via innerHTML in TypeScript",
        "node.innerHTML = payload;",
        "node.textContent = payload;",
    ),
    # ---- TSX (TS006-TS010) ----
    (
        "TS006", "tsx", "high", [79], ["A03:2021"], TSX_ATTR,
        [p("text_equals", "name", "dangerouslySetInnerHTML")],
        "React dangerouslySetInnerHTML with untrusted markup",
        "<div dangerouslySetInnerHTML={{ __html: html }} />",
        "<div>{html}</div>",
    ),
    (
        "TS007", "tsx", "high", [79], ["A03:2021"], TSX_ATTR_STR,
        [p("text_equals", "name", "href"), p("contains", "val", "javascript:")],
        "javascript: URL in JSX attribute",
        '<a href="javascript:alert(1)">x</a>',
        '<a href="https://example.com">x</a>',
    ),
    (
        "TS008", "tsx", "high", [95], ["A03:2021"], JS_CALL_ARG,
        [p("text_equals", "callee", "eval"), cond("arg")],
        "Dynamic code execution via eval() in TSX",
        "eval(payload);",
        "render(payload);",
    ),
    (
        "TS009", "tsx", "medium", [1021], ["A04:2021"], TSX_ATTR_STR,
        [p("text_equals", "name", "target"), p("contains", "val", "_blank")],
        "target=_blank without rel=noopener",
        '<a target="_blank" href="x">x</a>',
        '<a href="x">x</a>',
    ),
    (
        "TS010", "tsx", "high", [79], ["A03:2021"], TSX_ATTR,
        [p("text_equals", "name", "onClick")],
        "Inline handler attribute receives raw payload",
        "<button onClick={handler} />",
        "<button type=\"button\" />",
    ),
    # ---- Python (PY001-PY010) ----
    (
        "PY001", "python", "high", [95], ["A03:2021"], PY_CALL,
        [p("text_equals", "callee", "eval"), cond("arg")],
        "Dynamic code execution via eval()",
        "eval(user_input)",
        "compute(user_input)",
    ),
    (
        "PY002", "python", "high", [95], ["A03:2021"], PY_CALL,
        [p("text_equals", "callee", "exec"), cond("arg")],
        "Dynamic code execution via exec()",
        "exec(user_input)",
        "run(user_input)",
    ),
    (
        "PY003", "python", "high", [502], ["A08:2021"], PY_METHOD,
        [p("text_equals", "obj", "pickle"), p("text_equals", "prop", "loads")],
        "Unsafe pickle deserialization",
        "pickle.loads(data)",
        "json.loads(data)",
    ),
    (
        "PY004", "python", "high", [502], ["A08:2021"], PY_METHOD,
        [p("text_equals", "obj", "yaml"), p("text_equals", "prop", "load")],
        "Unsafe YAML deserialization",
        "yaml.load(stream)",
        "yaml.safe_load(stream)",
    ),
    (
        "PY005", "python", "high", [78], ["A03:2021"], PY_KWARG_TRUE,
        [p("text_equals", "kw", "shell")],
        "Command injection via shell=True",
        "subprocess.run(cmd, shell=True)",
        "subprocess.run(cmd, shell=False)",
    ),
    (
        "PY006", "python", "high", [89], ["A03:2021"], PY_METHOD,
        [p("text_equals", "prop", "execute"), p("contains", "arg", "+")],
        "SQL injection via string concatenation",
        'cur.execute("SELECT * FROM t WHERE user_id=" + user_id)',
        'cur.execute("SELECT * FROM t WHERE id = 1")',
    ),
    (
        "PY007", "python", "high", [798], ["A02:2021"], PY_ASSIGN_STR,
        [p("text_equals", "name", "api_key"), p("has_prefix", "val", QUOTE)],
        "Hardcoded API key",
        'api_key = "sk-live-0123456789"',
        'api_key = os.environ["API_KEY"]',
    ),
    (
        "PY008", "python", "medium", [295], ["A02:2021"], PY_KWARG_FALSE,
        [p("text_equals", "kw", "verify")],
        "TLS verification disabled",
        "requests.get(url, verify=False)",
        "requests.get(url, verify=True)",
    ),
    (
        "PY009", "python", "medium", [328], ["A02:2021"], PY009_MD5,
        [
            p("text_equals", "prop", "md5"),
            p("not_contains", "args", "usedforsecurity=False"),
        ],
        "Weak hash algorithm (MD5)",
        "hashlib.md5(data)",
        PY009_NEGATIVE,
    ),
    (
        "PY010", "python", "low", [617], ["A04:2021"], PY010_ASSERT_SECURITY,
        [],
        "assert used for security check (stripped with -O)",
        "assert user.is_admin",
        PY010_NEGATIVE,
    ),
    (
        # A PEM private key in SOURCE. The block is a string, not a
        # configuration key, so it is a different query from CFG010 and a
        # different rule: CFG010 looks at a JSON key, this looks at the
        # CONTENT of a string.
        #
        # MEASURED 2026-12-12 on `riantr/moonbit_openssl@0.1.0`: three PEM
        # private keys sat in `tools/gen_rsa_vectors.py` and no rule reported
        # them -- the pack had a rule for a secret in a configuration file and
        # none for a private key written into a source file.
        "PY011", "python", "high", [321], ["A02:2021"], PY_PEM_PRIVATE,
        [],
        "Private key material embedded in source",
        'KEY_PEM = """-----BEGIN PRIVATE KEY-----\n'
        'MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBALGnjqX8GXZUrIiN\n'
        '-----END PRIVATE KEY-----"""\n',
        'PUBLIC_PEM = """-----BEGIN PUBLIC KEY-----\n'
        'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n'
        '-----END PUBLIC KEY-----"""\n'
        # The MARKER on its own is not a key: it is what a PEM reader holds.
        'PRIVATE_MARKER = """-----BEGIN PRIVATE KEY-----\n"""\n',
    ),
    (
        # os.system() is the classic Python command-injection sink and the
        # pack had no rule for it: MEASURED by a probe, `os.system(cmd)` was
        # reported as clean. Literal arguments are excluded on both quote
        # styles, so `os.system("ls -l")` stays unreported.
        "PY012", "python", "high", [78], ["A03:2021"], PY_METHOD,
        [
            p("text_equals", "obj", "os"),
            p("text_equals", "prop", "system"),
            cond("arg"),
            p("not_has_prefix", "arg", "'"),
        ],
        "Command injection via os.system()",
        "os.system(user_input)",
        'os.system("ls -l")\nos.system(\'echo hi\')\n',
    ),
    # ---- Java (JAVA001-JAVA010) ----
    (
        "JAVA001", "java", "high", [78], ["A03:2021"], JAVA_CALL,
        [p("text_equals", "name", "exec"), cond("arg")],
        "Command injection via Runtime.exec()",
        'Runtime.getRuntime().exec(input);',
        'Runtime.getRuntime().exec("ls -l");',
    ),
    (
        "JAVA002", "java", "high", [89], ["A03:2021"], JAVA_CALL,
        [p("text_equals", "name", "executeQuery"), p("contains", "arg", "+")],
        "SQL injection via concatenated query",
        'stmt.executeQuery("SELECT * FROM t WHERE user_id=" + userId);',
        'stmt.executeQuery("SELECT * FROM t WHERE id = 1");',
    ),
    (
        "JAVA003", "java", "high", [798], ["A02:2021"], JAVA_LOCAL_STR,
        [p("text_equals", "name", "password")],
        "Hardcoded password",
        'String password = "hunter2";',
        'String password = System.getenv("PASSWORD");',
    ),
    (
        "JAVA004", "java", "high", [611], ["A05:2021"], JAVA_NEW,
        [p("text_equals", "t", "DocumentBuilderFactory")],
        "XXE-prone XML parser factory",
        "DocumentBuilderFactory dbf = new DocumentBuilderFactory(null);",
        "SAXParserFactory spf = new SAXParserFactory(null);",
    ),
    (
        "JAVA005", "java", "high", [502], ["A08:2021"], JAVA_NEW,
        [p("text_equals", "t", "ObjectInputStream")],
        "Java deserialization of untrusted data",
        "new ObjectInputStream(input);",
        "new DataInputStream(input);",
    ),
    (
        "JAVA006", "java", "medium", [338], ["A02:2021"], JAVA_NEW,
        [p("text_equals", "t", "Random")],
        "Predictable random generator for tokens",
        "new Random(seed);",
        "new SecureRandom(seed);",
    ),
    (
        "JAVA007", "java", "medium", [22], ["A01:2021"], JAVA_NEW,
        [p("text_equals", "t", "File"), cond("arg")],
        "File handle built from unvalidated path",
        'new File(userInput);',
        'new File("/srv/data/fixed.txt");',
    ),
    (
        "JAVA008", "java", "medium", [532], ["A09:2021"], JAVA_CALL,
        [p("text_equals", "name", "info"), p("contains", "arg", "password")],
        "Sensitive value written to log",
        'log.info("login password=" + password);',
        'log.info("login ok");',
    ),
    (
        "JAVA009", "java", "medium", [327], ["A02:2021"], JAVA_CALL,
        [p("text_equals", "name", "getInstance"), p("contains", "arg", "DES")],
        "Weak cipher algorithm (DES)",
        'Cipher.getInstance("DES/ECB/PKCS5Padding");',
        'Cipher.getInstance("AES/GCM/NoPadding");',
    ),
    (
        "JAVA010", "java", "low", [209], ["A09:2021"], JAVA_CALL_PLAIN,
        [p("text_equals", "name", "printStackTrace")],
        "Stack trace printed instead of handled",
        "e.printStackTrace();",
        'log.error("failed", e);',
    ),
    # ---- JSON configuration (CFG001-CFG010) ----
    # CFG003 uses contains_ignore_case: CORS/header names are case-insensitive
    # by RFC, so the fixture deliberately lowercases the key to exercise it.
    (
        "CFG001", "json", "high", [798], ["A02:2021"], JSON_PAIR_STR,
        [p("contains", "key", "password")],
        "Plaintext password in configuration",
        '{\n  "password": "hunter2",\n  "name": "svc"\n}',
        '{\n  "username": "svc",\n  "name": "svc"\n}',
    ),
    (
        "CFG002", "json", "medium", [489], ["A05:2021"], JSON_PAIR_TRUE,
        [p("contains", "key", "debug")],
        "Debug mode enabled in configuration",
        '{\n  "debug": true,\n  "name": "svc"\n}',
        '{\n  "debug": false,\n  "name": "svc"\n}',
    ),
    (
        "CFG003", "json", "high", [942], ["A05:2021"], JSON_PAIR_STR,
        [p("contains_ignore_case", "key", "Origin"), p("contains", "val", "*")],
        "Permissive CORS origin",
        '{\n  "allowedorigin": "*",\n  "name": "svc"\n}',
        '{\n  "allowedOrigin": "https://app.example.com",\n  "name": "svc"\n}',
    ),
    (
        "CFG004", "json", "high", [319], ["A02:2021"], JSON_PAIR_FALSE,
        [p("contains", "key", "tls")],
        "TLS verification disabled in configuration",
        '{\n  "tlsVerify": false,\n  "name": "svc"\n}',
        '{\n  "tlsVerify": true,\n  "name": "svc"\n}',
    ),
    (
        "CFG005", "json", "medium", [732], ["A01:2021"], JSON_PAIR_STR,
        [p("contains", "key", "permission"), p("contains", "val", "*")],
        "Wildcard permission grant",
        '{\n  "permissions": "*",\n  "name": "svc"\n}',
        '{\n  "permissions": "read",\n  "name": "svc"\n}',
    ),
    (
        "CFG006", "json", "high", [798], ["A02:2021"], JSON_PAIR_STR,
        [p("contains", "key", "token")],
        "Hardcoded token in configuration",
        '{\n  "api_token": "tok_9f8e7d6c",\n  "name": "svc"\n}',
        '{\n  "authRef": "vault:svc/token",\n  "name": "svc"\n}',
    ),
    (
        "CFG007", "json", "high", [942], ["A05:2021"], JSON_PAIR_STR,
        [p("contains", "key", "host"), p("contains", "val", "*")],
        "Wildcard host binding",
        '{\n  "allowed_host": "*",\n  "name": "svc"\n}',
        '{\n  "allowed_host": "app.example.com",\n  "name": "svc"\n}',
    ),
    (
        "CFG008", "json", "high", [295], ["A02:2021"], JSON_PAIR_FALSE,
        [p("contains", "key", "verify")],
        "Verification disabled in configuration",
        '{\n  "verifySsl": false,\n  "name": "svc"\n}',
        '{\n  "verifySsl": true,\n  "name": "svc"\n}',
    ),
    (
        "CFG009", "json", "medium", [327], ["A02:2021"], JSON_PAIR_STR,
        [p("contains", "key", "cipher"), p("contains", "val", "RC4")],
        "Weak cipher suite enabled",
        '{\n  "cipherSuite": "RC4-SHA",\n  "name": "svc"\n}',
        '{\n  "cipherSuite": "TLS_AES_256_GCM_SHA384",\n  "name": "svc"\n}',
    ),
    (
        # The key SPELLINGS are an OR, so the alternation rides in a native
        # `#match?` inside the capture list: the host-side predicates are ANDed
        # and carry no regex, so they cannot express it.
        "CFG010", "json", "high", [522], ["A05:2021"], JSON_PAIR_SECRET,
        [],
        "Secret material stored in plaintext configuration",
        '{\n  "client_secret": "s3cr3t-value",\n  "name": "svc"\n}',
        # The negative case carries the two shapes the corpus taught: a key
        # that holds a REFERENCE, and a key whose word is part of a longer
        # word. The second one is the measured false positive -- the NuGet
        # package identifier `Microsoft.Extensions.Configuration.UserSecrets`.
        '{\n  "vaultRef": "vault:svc/credential",\n'
        '  "UserSecrets": "Microsoft.Extensions.Configuration.UserSecrets",\n'
        '  "name": "svc"\n}',
    ),
    # ---- MoonBit (MB001-MB010): first-batch rules from the P4 spike ----
    (
        # `@process.run` takes an argv array and does NOT go through a shell,
        # so this is CWE-426 (untrusted executable path), not CWE-78 (OS
        # command injection). Calling it "Command injection" sent readers to
        # look for shell metacharacters that cannot exist in an argv array.
        "MB001", "moonbit", "high", [426], ["A03:2021"], MB_CALL_PKG,
        [p("text_equals", "pkg", "@process"), p("text_equals", "fn", ".run"),
         p("not_has_prefix", "arg", QUOTE)],
        "Untrusted executable path: process.run with a non-literal program",
        'fn main {\n  @process.run(cmd, args)\n}\n',
        'fn main {\n  @process.run("ls", args)\n}\n',
    ),
    # MB002 is the MoonBit twin of C006 and CPP005: the same CWE-22 path
    # traversal, on a file the program opens. Those two carry the literal
    # guard and MB002 did not, so `@fs.read_file("grammar/grammar.json")` was
    # reported as a traversal of a path the program wrote itself.
    #
    # MEASURED on riantr/Workbuddy/moonbit_KuiwanCodeSecurity: five findings
    # in that one tree sat on literal paths -- `p0-spike/moonbit-grammar/bin/
    # main.mbt:5`, `p0-spike/moonbit-grammar/rules_check/main.mbt:107`,
    # `p0-spike/moonbit-grammar/verify/main.mbt:11`, and two under
    # `sast-mbt/` -- and all five were visible in the report.
    #
    # The rule now names the whole `@fs` READ family, not one API of it. The
    # MoonBit stdlib has more than one read API, so naming one of them left
    # the rest of the family invisible. `contains` is the pack's own way of
    # naming a family (CFG001 names every key that contains "password", CFG006
    # every key that contains "token"), and it needs no regex: the method name
    # of `@fs.read_file` is ".read_file", so "read_" matches the read family
    # and not `@fs.readdir`. The write/remove side is a separate high-severity
    # rule (MB012), so a write call in this negative fixture is NOT a read hit
    # and is kept as a non-read family member (`@fs.create_dir`): a non-literal
    # write here would also match MB012, which is another rule's positive.
    #
    # A DIRECTORY LISTING is not a file read, and the rule does not take it:
    # the two spellings of the listing are `read_dir` (the current stdlib) and
    # `readdir` (the older one), and the first would match the prefix. The
    # `not_contains` closes that, so the rule means the same thing under both
    # spellings -- and the pack's other path rules are content reads too
    # (`JS010` `fs.readFile`, `C006` and `CPP005` `fopen`).
    #
    # MEASURED on riantr/Workbuddy (69 trees): `@fs.read_text` is called **38**
    # times in **22** files across **11** trees, and **32** of those calls take
    # a path that is NOT a string literal -- the exact shape MB002 already
    # reports for `@fs.read_file`. MEASURED on THIS tree: seven calls of its
    # own were invisible to its own scanner, in `libs/cache/cache.mbt`,
    # `libs/source-file/discover.mbt`, `libs/orchestrator/tree.mbt`,
    # `src/command/backend.mbt` and `apps/rules-validate/main.mbt`.
    (
        # READ side, medium: a CLI tool reading the path the operator named is
        # its job; only an UNTRUSTED path (the `untrusted` sink trust in
        # taint.json) confirms it, and the write/delete side carries the high
        # severity (MB012).
        "MB002", "moonbit", "medium", [22], ["A01:2021"], MB_CALL_PKG,
        [p("text_equals", "pkg", "@fs"), p("contains", "fn", "read_"),
         p("not_contains", "fn", "read_dir"), cond("arg")],
        "Path traversal: an fs read with an untrusted path",
        'fn main {\n  let d = @fs.read_file(user_path)\n}\n',
        'fn main {\n  @fs.create_dir(path)\n  let e = @fs.read_file("config/rules.json")\n  let f = @fs.read_text("config/rules.json")\n  let g = @fs.read_dir(some_dir)\n}\n',
    ),
    (
        # WRITE / DELETE side, high: an archive-entry or attacker-named path
        # that overwrites or removes a file. The sink in taint.json demands an
        # UNTRUSTED source, so a path the operator typed stays refuted
        # (`operator-trust`) and `--taint strict` prunes it.
        "MB012", "moonbit", "high", [22], ["A01:2021"], MB_WRITE_PATH,
        [p("text_equals", "pkg", "@fs"), cond("arg")],
        "Path traversal: an fs write or remove with an untrusted path",
        'fn main {\n  @fs.write_text(user_path, payload)\n}\n',
        'fn main {\n  @fs.read_file("config/rules.json")\n  @fs.write_text("config/out.json", data)\n  @fs.remove("config/tmp.txt")\n}\n',
    ),
    (
        "MB003", "moonbit", "high", [798], ["A07:2021"], MB_CONST_STR,
        [p("contains", "name", "KEY"), p("has_prefix", "str", '"sk_')],
        "Hardcoded API key in const definition",
        'const API_KEY : String = "sk_live_1234567890"\n',
        'const API_KEY : String = "production"\n',
    ),
    (
        "MB004", "moonbit", "medium", [328], ["A02:2021"], MB_CALL_PKG,
        [p("text_equals", "pkg", "@crypto"), p("text_equals", "fn", ".md5")],
        "Weak hash: crypto.md5",
        'fn main {\n  let h = @crypto.md5(data)\n}\n',
        'fn main {\n  let h = @crypto.sha256(data)\n}\n',
    ),
    (
        "MB005", "moonbit", "medium", [338], ["A02:2021"], MB_RAND_METHOD,
        [p("text_equals", "pkg", "@random"), p("text_equals", "ty", ".Rand"),
         p("text_equals", "fn", "new")],
        "Weak RNG: Rand::new() (use Rand::chacha8 for tokens)",
        'fn main {\n  let r = @random.Rand::new()\n}\n',
        'fn main {\n  let r = @random.Rand::chacha8()\n}\n',
    ),
    (
        "MB006", "moonbit", "high", [295], ["A02:2021"], MB_TLS_VERIFY,
        [p("text_equals", "pkg", "@tls"), p("text_equals", "label", "verify"),
         p("text_equals", "val", "false")],
        "TLS verification disabled: verify=false",
        'fn main {\n  let t = @tls.Tls::client(inner, verify=false)\n}\n',
        'fn main {\n  let t = @tls.Tls::client(inner, verify=true)\n}\n',
    ),
    (
        "MB007", "moonbit", "medium", [532], ["A09:2021"], MB_ENV_LOG,
        [p("text_equals", "fn", "println"), p("text_equals", "pkg", "@env"),
         p("text_equals", "getter", ".get_env_var")],
        "Sensitive env value written to log",
        'fn main {\n  println(@env.get_env_var("TOKEN"))\n}\n',
        'fn main {\n  println("constant")\n}\n',
    ),
    (
        # Every `extern "C"` declaration is FFI, and FFI is the ONLY way MoonBit
        # calls a native API -- so at medium this fired on every FFI file and
        # had no discriminating power. Info keeps the fact in the report
        # without tripping any --fail-on threshold above info.
        "MB008", "moonbit", "info", [1116], ["A06:2021"], MB_EXTERN,
        [p("contains", "lib", '"C"')],
        "FFI boundary: external C linkage",
        'extern "C"\nfn c_func() -> Int\n',
        'fn pure_fn() -> Int {\n  42\n}\n',
    ),
    (
        "MB009", "moonbit", "medium", [327], ["A02:2021"], MB_HMAC,
        [p("text_equals", "pkg", "@crypto"), p("text_equals", "fn", ".hmac"),
         p("text_equals", "label", "digest"), p("text_equals", "alg", "MD5")],
        "Weak HMAC digest: MD5",
        'fn main {\n  let m = @crypto.hmac(data, key, digest=MD5)\n}\n',
        'fn main {\n  let m = @crypto.hmac(data, key, digest=SHA256)\n}\n',
    ),
    (
        "MB010", "moonbit", "low", [390], ["A09:2021"], MB_EMPTY_CATCH,
        [],
        "Exception swallowed by empty catch",
        'fn main {\n  try { risky() } catch { }\n}\n',
        'fn main {\n  try { risky() } catch { e => println(e) }\n}\n',
    ),
    (
        # The MoonBit twin of PY011: the same PEM private key written into a
        # source file, in the language the scanner is written in and the
        # language the QA subject is written in. The node is `string_literal`
        # here and `string` in Python; the condition is the same header AND
        # the body after it -- see `PEM_PRIVATE_KEY`.
        #
        # MEASURED 2026-12-12 on `riantr/moonbit_openssl@0.1.0`: the pack had
        # no rule at all for private key material in a source file, in either
        # language.
        "MB011", "moonbit", "high", [321], ["A02:2021"], MB_PEM_PRIVATE,
        [],
        "Private key material embedded in source",
        'fn main {\n  let key = "-----BEGIN PRIVATE KEY-----\\n'
        'MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBALGnjqX8GXZUrIiN\\n'
        '-----END PRIVATE KEY-----"\n}\n',
        'fn main {\n  let key = "-----BEGIN PUBLIC KEY-----\\n'
        'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\\n'
        '-----END PUBLIC KEY-----"\n'
        # The MARKER on its own is not a key: it is what a PEM reader holds.
        '  let marker = "-----BEGIN OPENSSH PRIVATE KEY-----\\n"\n}\n',
    ),
    # ---- P3 language expansion: one injection rule per new grammar ----
    (
        "CS001", "csharp", "high", [78], ["A03:2021"], CS_INVOKE,
        [p("contains", "target", "Process.Start"), cond("arg")],
        "Command injection via Process.Start",
        "Process.Start(userInput);",
        'Process.Start("notepad");',
    ),
    (
        "GO001", "go", "high", [78], ["A03:2021"], GO_CALL,
        [p("contains", "target", "exec.Command"), cond("arg")],
        "Command injection via exec.Command",
        "exec.Command(userInput)",
        'exec.Command("echo")',
    ),
    (
        "RS001", "rust", "high", [78], ["A03:2021"], RS_CALL,
        [p("contains", "target", "Command::new"), cond("arg")],
        "Command injection via Command::new",
        "std::process::Command::new(userInput);",
        'std::process::Command::new("echo");',
    ),
    (
        "PHP001", "php", "high", [78], ["A03:2021"], PHP_CALL,
        [p("text_equals", "fn", "system"), cond("arg")],
        "Command injection via system()",
        "system($userInput);",
        'system("echo hi");',
    ),
    # ---- C (C001-C008) ----
    (
        "C001", "c", "high", [78], ["A03:2021"], C_CALL,
        [p("text_equals", "callee", "system"), cond("arg")],
        "Command injection via system()",
        "system(user_input);",
        'system("echo hi");',
    ),
    (
        "C002", "c", "high", [134], ["A03:2021"], C_CALL,
        [p("text_equals", "callee", "printf"), cond("arg")],
        "Format string from external input",
        "printf(user_input);",
        'printf("%s", user_input);',
    ),
    (
        "C003", "c", "high", [120, 787], ["A04:2021"], C_CALL2,
        [p("text_equals", "callee", "strcpy"), cond("arg")],
        "Unbounded copy into fixed buffer",
        "strcpy(buf, user_input);",
        'strcpy(buf, "safe");',
    ),
    (
        "C004", "c", "high", [242], ["A04:2021"], C_CALL,
        [p("text_equals", "callee", "scanf"), p("contains", "arg", "%s")],
        "Unsafe string input via scanf %s",
        'scanf("%s", buf);',
        'scanf("%d", &n);',
    ),
    (
        "C005", "c", "high", [89], ["A03:2021"], C_CALL2,
        [p("text_equals", "callee", "sqlite3_exec"), cond("arg")],
        "SQL injection via sqlite3_exec",
        "sqlite3_exec(db, query, 0, 0, 0);",
        'sqlite3_exec(db, "SELECT 1", 0, 0, 0);',
    ),
    (
        "C006", "c", "high", [22], ["A01:2021"], C_CALL,
        [p("text_equals", "callee", "fopen"), cond("arg")],
        "Path traversal via fopen",
        "fopen(user_path, \"r\");",
        'fopen("data.txt", "r");',
    ),
    (
        "C007", "c", "high", [798], ["A07:2021"],
        '(assignment_expression left: (identifier) @name right: (string_literal) @val) @assign',
        [p("contains_ignore_case", "name", "pass")],
        "Hardcoded password",
        'password = "hunter2";',
        "password = getenv(\"PW\");",
    ),
    (
        "C008", "c", "medium", [327], ["A02:2021"], C_CALL,
        [p("text_equals", "callee", "MD5")],
        "Weak hash MD5",
        "MD5(ctx, data, len);",
        "SHA256(ctx, data, len);",
    ),
    (
        "C009", "c", "high", [476], ["A04:2021"], "(identifier) @x",
        [p("text_equals", "x", "__lunashield_ir_only__")],
        "Unchecked malloc result",
        "void f(void) { int *p = malloc(4); *p = 1; }",
        "void f(void) { int *p = malloc(4); if (p != 0) { *p = 1; } }",
    ),
    (
        "C010", "c", "high", [416], ["A04:2021"], "(identifier) @x",
        [p("text_equals", "x", "__lunashield_ir_only__")],
        "Use after free",
        "void f(int *p) { free(p); *p = 1; }",
        'void f(int *p) { free(p); puts("done"); }',
    ),
    # ---- C++ (CPP001-CPP010) ----
    (
        "CPP001", "cpp", "high", [78], ["A03:2021"], C_CALL_ANY,
        [p("contains", "callee", "system"), cond("arg")],
        "Command injection via std::system",
        "std::system(user_input.c_str());",
        'std::system("echo hi");',
    ),
    (
        "CPP002", "cpp", "high", [134], ["A03:2021"], C_CALL_ANY,
        [p("contains", "callee", "printf"), cond("arg")],
        "Format string from external input",
        "printf(user_input.c_str());",
        'printf("%s", user_input.c_str());',
    ),
    (
        "CPP003", "cpp", "high", [120, 787], ["A04:2021"], C_CALL2,
        [p("contains", "callee", "strcpy"), cond("arg")],
        "Unbounded copy into fixed buffer",
        "strcpy(buf, user_input.c_str());",
        'strcpy(buf, "safe");',
    ),
    (
        "CPP004", "cpp", "high", [89], ["A03:2021"], C_CALL2,
        [p("contains", "callee", "sqlite3_exec"), cond("arg")],
        "SQL injection via sqlite3_exec",
        "sqlite3_exec(db, query.c_str(), 0, 0, 0);",
        'sqlite3_exec(db, "SELECT 1", 0, 0, 0);',
    ),
    (
        "CPP005", "cpp", "high", [22], ["A01:2021"], C_CALL,
        [p("text_equals", "callee", "fopen"), cond("arg")],
        "Path traversal via fopen",
        "fopen(user_path.c_str(), \"r\");",
        'fopen("data.txt", "r");',
    ),
    (
        "CPP006", "cpp", "high", [798], ["A07:2021"],
        '(assignment_expression left: (identifier) @name right: (string_literal) @val) @assign',
        [p("contains_ignore_case", "name", "secret")],
        "Hardcoded secret",
        'secret = "hunter2";',
        "secret = getenv(\"SECRET\");",
    ),
    (
        "CPP007", "cpp", "medium", [327], ["A02:2021"], C_CALL_ANY,
        [p("contains", "callee", "MD5")],
        "Weak hash MD5",
        "MD5(ctx, data, len);",
        "SHA256(ctx, data, len);",
    ),
    (
        "CPP008", "cpp", "high", [416], ["A04:2021"],
        '(call_expression function: (identifier) @callee arguments: (argument_list . (_) @arg)) @call',
        [p("text_equals", "callee", "free"), p("text_equals", "arg", "ptr")],
        "Use-after-free candidate (free of pointer expression)",
        "free(ptr);",
        "free(nullptr);",
    ),
    (
        "CPP009", "cpp", "medium", [476], ["A04:2021"],
        '(new_expression) @new',
        [p("not_contains", "new", "nothrow")],
        "Unchecked new without nothrow",
        "new Widget(arg);",
        "new (std::nothrow) Widget(arg);",
    ),
    (
        "CPP010", "cpp", "high", [78], ["A03:2021"], C_CALL,
        [p("text_equals", "callee", "system"), p("contains", "arg", "getenv")],
        "Command injection via getenv into system",
        'system(getenv("CMD"));',
        'system("echo hi");',
    ),
]

# The fixture extension of every language. These MUST match the extensions the
# scanner registers in `libs/lang-registry/registry.mbt`: a fixture whose
# extension the scanner does not know is skipped as `unregistered-language`, so
# the rule looks detected in the pack while being unreachable in the field.
EXT = {
    "javascript": "js",
    "typescript": "ts",
    "tsx": "tsx",
    "python": "py",
    "java": "java",
    "json": "json",
    "moonbit": "mbt",
    "csharp": "cs",
    "go": "go",
    "rust": "rs",
    "php": "php",
    "c": "c",
    "cpp": "cpp",
}

# MoonBit snippets are already complete source files; only two put the
# offending node on line 1 instead of line 2.
MB_POSITIVE_LINES = {"MB003": [1], "MB008": [1]}

# A rule may carry a second positive case in a SECOND FILE. Two positive
# cases in ONE file would not do: the rule's snippet is the constant "@fs",
# so both findings carry the same fingerprint and the per-(path, fingerprint)
# dedupe keeps one of them -- the limitation the QA ledger measures as "one
# finding per file, when the rule's snippet is a constant", and one that is
# deliberately not repaired (it is a decision about the gate). A second FILE
# has its own path, so both findings survive and the gate can check both.
#
# MB002 is the rule that needs it: the `@fs` READ family has five APIs, and
# the rule now names the family with one predicate, so the gate has to see a
# case for a member other than `read_file`.
#
# The path argument of the second case is `user_path`, and that is not a free
# choice. The taint manifest declares `var_user_path` as a moonbit SOURCE (a
# lowercase identifier containing "user_path"), and `check_sharded.py` pins
# that EVERY positive fixture survives `strict`: a fixture whose path has no
# declared source is PRUNED by the taint analysis, so it is reported in the
# default mode and MISSING in `strict`, and the gate fails.
# MEASURED 2026-12-09: the first gate run on this tree stopped at step 11 with
# "strict pruned declared positives: ['MB002/positive_read_text.mbt']".
EXTRA_POSITIVE_FILES = {
    "MB002": [
        (
            "positive_read_text.mbt",
            "fn main {\n  let e = @fs.read_text(user_path)\n}\n",
            [2],
        ),
    ],
}


def wrap(language: str, body: str) -> str:
    """Wrap a vulnerable/safe snippet into a compilable file."""
    if language == "java":
        return "class Probe {\n  void run(String input, String userInput, String payload) { %s }\n}\n" % body
    return body if body.endswith("\n") else body + "\n"


# Rules whose finding snippet (and therefore fingerprint) is a NAMED capture
# rather than the primary one. MB002's primary is the package identifier
# `@fs` -- a constant -- so every `@fs.read_*` call in one file shared one
# fingerprint and the per-(path, fingerprint) dedupe kept a single finding.
# Naming `call` keeps the primary WHERE IT WAS (the taint analysis finds the
# enclosing flow by the primary's byte offset) and makes the snippet the call
# text, so two different reads are two findings.
SNIPPET_CAPTURES = {
    "MB002": "call",
    "MB012": "call",
}


def rule_json(entry) -> dict:
    rid, lang, sev, cwe, owasp, query, preds, msg, _pos, _neg = entry
    out = {
        "id": rid,
        "language": lang,
        "severity": sev,
        "cwe": cwe,
        "owasp": owasp,
        "query": query,
        "predicates": preds,
        "message": msg,
        "enabled": True,
    }
    if rid in SNIPPET_CAPTURES:
        out["snippet_capture"] = SNIPPET_CAPTURES[rid]
    return out


def moonbit_escape(text: str) -> str:
    """Escape `text` so it can sit inside a MoonBit string literal.

    MoonBit string literals use the same escapes as Rust, plus `\\u{...}`
    for a code point that has no short escape.
    """
    out = []
    for ch in text:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F:
            out.append("\\u{%x}" % code)
        else:
            out.append(ch)
    return "".join(out)


def chunk_text(text: str, size: int = 900):
    """Split `text` into chunks, preferring to break on a newline.

    The break is kept inside a line so the generated file stays readable and
    a diff of it is still reviewable. The pack is ASCII, so a byte offset is
    a character offset and no chunk can split a character.
    """
    out = []
    i = 0
    while i < len(text):
        j = min(i + size, len(text))
        if j < len(text):
            nl = text.rfind("\n", i, j)
            if nl > i:
                j = nl + 1
        out.append(text[i:j])
        i = j
    return out


def embedded_accessor(name: str, text: str) -> str:
    """A MoonBit function returning `text` verbatim."""
    chunks = [
        '    "%s",' % moonbit_escape(chunk) for chunk in chunk_text(text)
    ]
    return (
        "///|\n"
        "pub fn %s() -> String {\n"
        "  let parts : Array[String] = [\n"
        "%s\n"
        "  ]\n"
        "  parts.join(\"\")\n"
        "}\n" % (name, "\n".join(chunks))
    )


def embedded_module(
    rules_text: str,
    taint_text: str,
    manifest_text: str,
    rules_sha: str,
    taint_sha: str,
) -> str:
    """The embedded copy of the rule pack, as a MoonBit source file."""
    return (
        "// The official rule pack, EMBEDDED.\n"
        "//\n"
        "// GENERATED by scripts/gen_rulepack.py -- DO NOT EDIT.\n"
        "//\n"
        "// WHY THIS FILE EXISTS. The published artifact is a WASM module that\n"
        "// `moonx` runs straight from the registry, and there the module's own\n"
        "// data files are NOT on disk at any stable relative path -- the\n"
        "// executing module is not in `.repos/` either. So the rules cannot be\n"
        "// read from `rulepacks/official/rules.json` at run time; they have to\n"
        "// travel INSIDE the artifact, and these constants are them.\n"
        "//\n"
        "// The bytes here are the EXACT bytes of `rules.json`, `taint.json` and\n"
        "// `manifest.json` in this directory. `RULES_SHA256` and `TAINT_SHA256`\n"
        "// are the digests of those bytes, so `verify_embedded` can prove at run\n"
        "// time that the embedded copy is the one the manifest describes -- a\n"
        "// truncated or tampered artifact is refused instead of scanned.\n"
        "//\n"
        "// The pack is ASCII, so the escapes below are only the JSON's own\n"
        "// quotes and backslashes plus the newlines.\n"
        "\n"
        "///|\n"
        "/// SHA-256 of the exact bytes of `rules.json`.\n"
        'pub const RULES_SHA256 : String = "%s"\n'
        "\n"
        "///|\n"
        "/// SHA-256 of the exact bytes of `taint.json`.\n"
        'pub const TAINT_SHA256 : String = "%s"\n'
        "\n"
        "///|\n"
        "fn sha256_hex(text : String) -> String {\n"
        "  @bithash.hex_encode(@bithash.sha256_raw(@utf8.encode(text)))\n"
        "}\n"
        "\n"
        "///|\n"
        "/// Check the embedded bytes against the digests the generator recorded.\n"
        "///\n"
        "/// This is the RUNTIME self-check of the published artifact. A false\n"
        "/// result means the rules inside the artifact are not the rules the\n"
        "/// manifest describes, and the caller must refuse to scan.\n"
        "pub fn verify_embedded() -> Bool {\n"
        "  sha256_hex(rules_json()) == RULES_SHA256 &&\n"
        "  sha256_hex(taint_json()) == TAINT_SHA256\n"
        "}\n"
        "\n"
        "%s"
        "\n"
        "%s"
        "\n"
        "%s"
        % (
            rules_sha,
            taint_sha,
            embedded_accessor("rules_json", rules_text),
            embedded_accessor("taint_json", taint_text),
            embedded_accessor("manifest_json", manifest_text),
        )
    )


def build():
    rules = [rule_json(e) for e in RULES]
    files = {}
    files[PACK / "rules.json"] = json.dumps(rules, indent=2, ensure_ascii=False) + "\n"
    sha = hashlib.sha256(files[PACK / "rules.json"].encode()).hexdigest()
    manifest = {
        "name": "official",
        # Keep in sync with the module version and pack.mbt: this is
        # the rule pack SNAPSHOT version, not the taint spec format version
        # (that one stays "1.0.0" inside taint.json and is a separate thing).
        "version": "0.4.17",
        "analyzer_min_version": "0.4.17",
        "rules_file": "rules.json",
        "rules_sha256": sha,
    }
    # S4b-5: the optional taint manifest is declared and checksummed here too,
    # keeping the generator as the single source of truth for manifest.json.
    taint_path = PACK / "taint.json"
    taint_text = ""
    taint_sha = ""
    if taint_path.exists():
        taint_bytes = taint_path.read_bytes()
        taint_text = taint_bytes.decode("utf-8")
        taint_sha = hashlib.sha256(taint_bytes).hexdigest()
        manifest["taint_file"] = "taint.json"
        manifest["taint_sha256"] = taint_sha
    files[PACK / "manifest.json"] = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    # The EMBEDDED copy: the same bytes, carried inside the artifact, so a
    # published module is self-contained and needs no data files at run time.
    files[PACK / "embedded.mbt"] = embedded_module(
        files[PACK / "rules.json"],
        taint_text,
        files[PACK / "manifest.json"],
        sha,
        taint_sha,
    )
    for entry in RULES:
        rid, lang, _sev, _cwe, _owasp, _q, _preds, _msg, pos, neg = entry
        ext = EXT[lang]
        base = FIXTURES / rid
        files[base / ("positive." + ext)] = wrap(lang, pos)
        files[base / ("negative." + ext)] = wrap(lang, neg)
        # A rule's positive fixture may carry more than one positive case, so
        # the expectation is a LIST of lines, and the count follows it.
        lines = MB_POSITIVE_LINES.get(
            rid, [2] if lang in ("java", "json", "moonbit") else [1]
        )
        extra = EXTRA_POSITIVE_FILES.get(rid, [])
        for name, body, _extra_lines in extra:
            files[base / name] = wrap(lang, body)
        if extra:
            per_file = {"positive." + ext: list(lines)}
            for name, _body, extra_lines in extra:
                per_file[name] = list(extra_lines)
            expected = {
                "rule_id": rid,
                "positive_findings": 1 + len(extra),
                "negative_findings": 0,
                "positive_lines": per_file,
            }
        else:
            expected = {
                "rule_id": rid,
                "positive_findings": len(lines),
                "negative_findings": 0,
                "positive_lines": lines,
            }
        files[base / "expected.json"] = json.dumps(expected, indent=2) + "\n"
    return files


def fixture_orphans(files):
    """Files under tests/fixtures that the generator no longer produces.

    A renamed extension leaves the old fixture behind. `check_golden.py` picks
    the first `positive.*` it finds and ignores the rest, so an orphan is not a
    visible failure -- it is a rule that silently stops being exercised.
    """
    if not FIXTURES.is_dir():
        return []
    generated = set()
    for path in files:
        try:
            path.relative_to(FIXTURES)
        except ValueError:
            continue
        generated.add(path.resolve())
    orphans = []
    for path in FIXTURES.rglob("*"):
        if path.is_file() and path.resolve() not in generated:
            orphans.append(path)
    return sorted(orphans)


def readme_severity_mix_stale():
    """README's `high N / medium M / low L` claims that the rule table contradicts.

    The README quotes the pack's severity mix twice in different wording
    ("The severity mix of the pack, measured: **high 62 / medium 21 / low 3**"
    and "Severity mix: **high 62 / medium 21 / low 3**"). Both are hand-written
    prose, so a rule added or re-graded leaves one of them stale silently --
    MEASURED 2026-12-15: the first claimed `high 60` (summing to 84) against a
    pack of 86 with 62 high. This check reads the TABLE and fails the gate
    (step 9 runs `--check`) on any claim that disagrees with it.
    """
    readme = ROOT / "README.md"
    if not readme.exists():
        return []
    counts = {"high": 0, "medium": 0, "low": 0}
    for entry in RULES:
        sev = entry[2]
        if sev in counts:
            counts[sev] += 1
    stale = []
    pattern = re.compile(r"high\s+(\d+)\s*/\s*medium\s+(\d+)\s*/\s*low\s+(\d+)")
    for lineno, line in enumerate(readme.read_text(encoding="utf-8").splitlines(), 1):
        for match in pattern.finditer(line):
            claimed = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
            actual = (counts["high"], counts["medium"], counts["low"])
            if claimed != actual:
                stale.append(
                    "README.md:%d: claims high %d / medium %d / low %d, the pack has "
                    "high %d / medium %d / low %d"
                    % ((lineno,) + claimed + actual)
                )
    return stale


README_LANGUAGE_NAMES = {
    "c": "C",
    "cpp": "C++",
    "csharp": "C#",
    "go": "Go",
    "java": "Java",
    "javascript": "JavaScript",
    "json": "JSON",
    "moonbit": "MoonBit",
    "php": "PHP",
    "python": "Python",
    "rust": "Rust",
    "typescript": "TypeScript",
    "tsx": "TSX",
}


def readme_rule_table_stale():
    """README's rule-count table that disagrees with `RULES`.

    MEASURED 2026-12-17: the table claimed MoonBit 10 / Python 10 (sum 84)
    while the pack has 86 rules (MB011 and PY011 were added in 0.4.12 and the
    hand-written table was never updated). The table is derived data, so the
    gate computes it from `RULES` instead of trusting prose.
    """
    readme = ROOT / "README.md"
    if not readme.exists():
        return []
    actual = Counter(entry[1] for entry in RULES)
    claimed = Counter()
    stale = []
    for lineno, line in enumerate(readme.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) != 4:
            continue
        for name, count in ((cells[0], cells[1]), (cells[2], cells[3])):
            if name == "—" or not count.isdigit():
                continue
            lang = next(
                (k for k, v in README_LANGUAGE_NAMES.items() if v == name), None
            )
            if lang is None:
                stale.append(
                    "README.md:%d: rule table names unknown language '%s'"
                    % (lineno, name)
                )
                continue
            claimed[lang] += int(count)
    for lang in sorted(set(actual) | set(claimed)):
        if actual.get(lang, 0) != claimed.get(lang, 0):
            stale.append(
                "README.md: rule table says %s %d, the pack has %d"
                % (README_LANGUAGE_NAMES.get(lang, lang),
                   claimed.get(lang, 0), actual.get(lang, 0))
            )
    if not stale and sum(claimed.values()) != len(RULES):
        stale.append(
            "README.md: rule table sums to %d, the pack has %d rules"
            % (sum(claimed.values()), len(RULES))
        )
    return stale


def missing_rule_fixtures(files):
    """Every rule id must have at least one positive fixture in the build.

    A rule whose fixture stops being generated is a rule that silently stops
    being exercised by `check_golden.py`; the generator asserts the positive
    control exists before writing (and during --check).
    """
    missing = []
    for entry in RULES:
        rid = entry[0]
        base = FIXTURES / rid
        if not any(
            p.parent == base and p.name.startswith("positive.") for p in files
        ):
            missing.append(rid)
    return missing


def main() -> int:
    files = build()
    orphans = fixture_orphans(files)
    missing_fixtures = missing_rule_fixtures(files)
    if missing_fixtures:
        for rid in missing_fixtures:
            print("missing positive fixture for rule:", rid)
        return 1
    if "--check" in sys.argv:
        stale = []
        for path, content in files.items():
            if not path.exists() or path.read_bytes() != content.encode("utf-8"):
                stale.append(path)
        stale.extend(orphans)
        if stale:
            for path in stale:
                print("stale:", path.relative_to(ROOT))
            return 1
        claims = readme_severity_mix_stale() + readme_rule_table_stale()
        if claims:
            for claim in claims:
                print("stale:", claim)
            return 1
        print("rulepack is up to date")
        return 0
    for path, content in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        # Binary write: Windows text mode would turn "\n" into "\r\n" and break
        # the manifest checksum, which is computed over the exact bytes.
        path.write_bytes(content.encode("utf-8"))
    for path in orphans:
        path.unlink()
        print("removed orphan fixture:", path.relative_to(ROOT))
    print("wrote %d files (%d rules)" % (len(files), len(RULES)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
