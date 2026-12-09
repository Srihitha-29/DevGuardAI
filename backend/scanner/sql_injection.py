import re

try:
    from .scan_utils import get_lang, read_lines, iter_code_lines, make_issue
except ImportError:  # flat layout
    from scan_utils import get_lang, read_lines, iter_code_lines, make_issue

START_RE = re.compile(
    r"\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b", re.I)

SQL_SHAPES = [
    re.compile(r"\bSELECT\b.+\bFROM\b.+\b(WHERE|LIKE|JOIN|ORDER\s+BY|GROUP\s+BY|LIMIT)\b", re.I),
    re.compile(r"\bSELECT\s+\*\s+FROM\s+\w+", re.I),
    re.compile(r"\bINSERT\s+INTO\b.+\bVALUES\b", re.I),
    re.compile(r"\bUPDATE\s+\w+\s+SET\b", re.I),
    re.compile(r"\bDELETE\s+FROM\b", re.I),
]

CONCAT_RE = re.compile(
    r"""["'`]\s*\+\s*[A-Za-z_\(\$]|[A-Za-z_\)\]0-9]\s*\+\s*["'`]""")
FPREFIX_RE = re.compile(r"""(?<![\w])(?:[fF][rR]?|[rR][fF])(?:\"\"\"|'''|"|')""")
FORMAT_RE = re.compile(r"\.format\s*\(|(?:String|MessageFormat)\.format\s*\(")
PERCENT_RE = re.compile(r"""["']\s*%\s*(?:\(|[A-Za-z_])""")
TEMPLATE_RE = re.compile(r"`[^`]*\$\{[^}]+\}[^`]*`")
CFORMAT_RE = re.compile(r"\b(?:sprintf|snprintf|strcat|strncat)\s*\(")
PHP_INTERP_RE = re.compile(r'"[^"]*\$\w+[^"]*"')


def _window(code, idx):
    """The SQL statement text starting at code[idx] (follows triple quotes
    and line continuations, not unrelated parentheses)."""
    text = code[idx][1]
    j = idx
    for q in ('"""', "'''"):
        if text.count(q) % 2 == 1:
            while j + 1 < len(code) and j - idx < 25:
                j += 1
                text += " " + code[j][1]
                if q in code[j][1]:
                    break
            return text, j
    extra = 0
    while j + 1 < len(code) and extra < 3:
        cur = code[j][1].rstrip()
        nxt = code[j + 1][1].lstrip()
        if cur.endswith(("+", ",", "\\", "%", ".")) or nxt.startswith(("+", ".", "%")):
            j += 1
            extra += 1
            text += " " + code[j][1]
        else:
            break
    return text, j


def _looks_like_sql(text):
    return any(p.search(text) for p in SQL_SHAPES)


def _is_dynamic_sql(text, lang):
    if CONCAT_RE.search(text):
        return True
    m = FPREFIX_RE.search(text)
    if m and re.search(r"\{[^{}]+\}", text[m.end():]):
        return True
    if FORMAT_RE.search(text):
        return True
    if PERCENT_RE.search(text) and re.search(r"%[sdr]|%\(", text):
        return True
    if TEMPLATE_RE.search(text):
        return True
    if lang in ("c", "unknown") and CFORMAT_RE.search(text):
        return True
    if lang in ("php", "unknown") and PHP_INTERP_RE.search(text):
        return True
    return False


def detect_sql_injection(file_path):
    issues = []
    lang = get_lang(file_path)
    code = list(iter_code_lines(read_lines(file_path), lang))
    covered_until = -1
    for idx, (no, text) in enumerate(code):
        if idx <= covered_until or not START_RE.search(text):
            continue
        stmt, end = _window(code, idx)
        if _looks_like_sql(stmt) and _is_dynamic_sql(stmt, lang):
            issues.append(make_issue("SQL Injection", "High", file_path, no, text))
            covered_until = end
    return issues
