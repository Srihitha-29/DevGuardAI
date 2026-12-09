"""Shared helpers for the DevGuard AI static detectors."""
import os
import re

EXT_LANG = {
    ".py": "py", ".java": "java",
    ".c": "c", ".h": "c", ".cpp": "c", ".cc": "c", ".cxx": "c", ".hpp": "c",
    ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js",
    ".php": "php",
}


def get_lang(file_path):
    return EXT_LANG.get(os.path.splitext(file_path)[1].lower(), "unknown")


def read_lines(file_path):
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        return f.readlines()


def make_issue(issue_type, severity, file_path, line_no, code):
    return {
        "type": issue_type,
        "severity": severity,
        "file": os.path.basename(file_path),
        "line": line_no,
        "code": code.strip(),
    }


def iter_code_lines(lines, lang):
    """Yield (line_number, text) for lines that are real code.

    Skips blank lines, full-line comments, block comments and Python
    docstrings so that commented-out code does not create findings.
    """
    c_style = lang in ("java", "c", "js", "php", "unknown")
    in_block = False
    in_doc = None
    in_str = None
    for no, raw in enumerate(lines, start=1):
        line = raw.rstrip("\r\n")
        s = line.strip()
        if not s:
            continue
        if c_style:
            if in_block:
                if "*/" in s:
                    in_block = False
                    s = s.split("*/", 1)[1].strip()
                    if not s:
                        continue
                    line = s
                else:
                    continue
            if s.startswith("/*"):
                if "*/" not in s:
                    in_block = True
                    continue
                s = s.split("*/", 1)[1].strip()
                if not s:
                    continue
                line = s
            if s.startswith("//") or s.startswith("*"):
                continue
        if lang in ("py", "php", "unknown") and s.startswith("#"):
            continue
        if lang == "py":
            if in_doc:                      # inside a docstring: skip
                if in_doc in s:
                    in_doc = None
                continue
            if in_str:                      # inside an assigned triple-quoted string: keep as code
                if in_str in s:
                    in_str = None
                yield no, line
                continue
            m = re.match(r"""^[rRuUbBfF]{0,2}(\"\"\"|''')""", s)
            if m:                           # line starts with a triple quote: docstring
                q = m.group(1)
                if q not in s[m.end():]:
                    in_doc = q
                continue
            for q in ('"""', "'''"):
                if line.count(q) % 2 == 1:  # string opened mid-line (e.g. x = f"""...)
                    in_str = q
                    break
        yield no, line


def mask_strings(line):
    """Replace string contents with 'x' (same length) so code patterns do
    not match text that only appears inside string literals."""
    out, q, i = [], None, 0
    while i < len(line):
        c = line[i]
        if q:
            if c == "\\" and i + 1 < len(line):
                out.append("xx")
                i += 2
                continue
            if c == q:
                q = None
                out.append(c)
            else:
                out.append("x")
        else:
            if c in "\"'`":
                q = c
            out.append(c)
        i += 1
    return "".join(out)


def call_args(text, start):
    """Return the text inside a call's parentheses; `start` is the index just
    after the opening parenthesis."""
    depth, i, quote, out = 1, start, None, []
    while i < len(text):
        c = text[i]
        if quote:
            out.append(c)
            if c == "\\" and i + 1 < len(text):
                i += 1
                out.append(text[i])
            elif c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
            out.append(c)
        elif c == "(":
            depth += 1
            out.append(c)
        elif c == ")":
            depth -= 1
            if depth == 0:
                break
            out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


_LITERAL_RE = re.compile(
    r'''[A-Za-z]{0,2}(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`$]*`)''')


def is_dynamic(args, lang="unknown"):
    """True if the argument text is built from something other than plain
    string literals (variables, concatenation, f-strings, templates)."""
    if re.search(r"""(?<![\w])[fF][rR]?(?:"[^"]*\{[^}]+\}|'[^']*\{[^}]+\})""", args):
        return True
    if "${" in args:
        return True
    if lang == "php" and re.search(r'"[^"]*\$\w', args):
        return True
    rest = _LITERAL_RE.sub("", args)
    rest = re.sub(r"\b(new|String|Arrays|asList|List|of|char|const)\b|[\[\]{}(),\s]", "", rest)
    return bool(rest)


SQL_CONTEXT_RE = re.compile(
    r"\b(select|insert|update|delete)\b.*\b(from|into|set|where|values)\b", re.I)


# ---------- names and values ----------

ASSIGN_RE = re.compile(
    r"""["']?([A-Za-z_][\w\-\.]*)["']?\]?(?:\s*:\s*[\w\[\]\., ]+?)?\s*[:=]\s*(?:[bBuUrR]{1,2})?(["'])((?:\\.|(?!\2).)*)\2""")
DEFINE_RE = re.compile(r"""^\s*#\s*define\s+([A-Za-z_]\w*)\s+(["'])((?:\\.|(?!\2).)*)\2""")


def iter_assignments(line):
    """Yield (name, string_value) for `name = "value"`, `"name": "value"`,
    `name: "value"` and C `#define NAME "value"`."""
    m = DEFINE_RE.match(line)
    if m:
        yield m.group(1), m.group(3)
        return
    for m in ASSIGN_RE.finditer(line):
        yield m.group(1), m.group(3)


def norm_name(name):
    last = re.split(r"[.\[]", name)[-1]
    return re.sub(r"[_\-]", "", last).lower()


_PW_NEG = ("hash", "field", "label", "input", "prompt", "placeholder", "regex",
           "pattern", "url", "policy", "len", "rule", "error", "msg", "message",
           "hint", "help", "title", "type", "reset", "expir", "salt",
           "strength", "validator", "valid")


def is_password_name(name):
    n = norm_name(name)
    if not any(k in n for k in ("password", "passwd", "pwd", "passphrase")):
        return False
    return not any(k in n for k in _PW_NEG)


_SECRET_KEYS = ("apikey", "secret", "privatekey", "accesskey", "authkey",
                "signingkey", "encryptionkey", "token", "credential",
                "bearer", "jwt")
_SECRET_NEG = ("tokenizer", "maxtoken", "tokentype", "tokenurl",
               "tokenendpoint", "tokenexpir", "tokenlimit", "tokencount",
               "secretname", "secretpath", "secretfile", "secretmanager")
_SECRET_END_NEG = ("env", "envvar", "var", "name", "path", "file", "url",
                   "uri", "header", "param", "field", "label")


def is_secret_name(name):
    n = norm_name(name)
    if not any(k in n for k in _SECRET_KEYS):
        return False
    if any(k in n for k in _SECRET_NEG):
        return False
    return not n.endswith(_SECRET_END_NEG)


_PLACEHOLDER_RE = re.compile(
    r"^(<.*>|\$\{.*\}|\{\{.*\}\}|x{3,}|\*+|\.+|your[_\- ].*|.*[_\- ]here|"
    r"(enter|type|input|insert)[_\- ].*|none|null|todo|dummy|placeholder)$", re.I)


def is_placeholder(value):
    return bool(_PLACEHOLDER_RE.match(value.strip()))


def is_template(value):
    return bool(re.search(r"\{[^}]*\}|%\(?\w*\)?[sdr]|\$\{", value))


_COMMON = ["password", "passwd", "admin", "root", "qwerty", "welcome", "test",
           "guest", "user", "letmein", "changeme", "secret", "default",
           "login", "master", "dragon", "monkey", "iloveyou", "abc123",
           "123456", "111111", "000000", "pass"]


def is_weak_password(value):
    """Return (is_weak, severity) for a literal password value."""
    v = value.strip()
    low = v.lower()
    if not v:
        return False, None
    common = False
    for w in _COMMON:
        if len(w) >= 5:
            if w in low:
                common = True
        elif low.startswith(w) or low.rstrip("0123456789!@#$._-") == w:
            common = True
    if len(v) < 6 or v.isdigit() or (common and len(v) <= 14):
        return True, "High"
    if (len(v) < 8 or re.fullmatch(r"[a-z]+\d+|\d+[a-z]+", low)
            or re.fullmatch(r"(.)\1+", v)):
        return True, "Medium"
    return False, None
