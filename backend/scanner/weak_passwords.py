import re

try:
    from .scan_utils import (get_lang, read_lines, iter_code_lines, make_issue,
                             iter_assignments, is_password_name, is_placeholder,
                             is_template, is_weak_password, SQL_CONTEXT_RE)
except ImportError:
    from scan_utils import (get_lang, read_lines, iter_code_lines, make_issue,
                            iter_assignments, is_password_name, is_placeholder,
                            is_template, is_weak_password, SQL_CONTEXT_RE)

# Password-length policy checks, e.g. len(password) >= 4, password.length() > 5
POLICY_LEN_RE = [
    re.compile(r"len\(\s*\w*(?:pass|pwd)\w*\s*\)\s*(>=|<=|>|<)\s*(\d+)", re.I),
    re.compile(r"\w*(?:pass|pwd)\w*\s*\.\s*length(?:\(\s*\))?\s*(>=|<=|>|<)\s*(\d+)", re.I),
]
POLICY_CONST_RE = re.compile(
    r"\w*(?:password|passwd|pwd)\w*(?:min|len)\w*\s*[=:]\s*(\d+)\b", re.I)
COMPARE_RE = [
    re.compile(r"\w*(?:pass|pwd)\w*\s*==\s*[\"']([^\"']+)[\"']", re.I),
    re.compile(r"\w*(?:pass|pwd)\w*\s*\.\s*equals\(\s*[\"']([^\"']+)[\"']\s*\)", re.I),
]
MIN_OK_LENGTH = 8


def _accepted_min(op, n):
    # smallest length the check lets through
    return n + 1 if op in (">", "<=") else n


def detect_weak_passwords(file_path):
    issues = []
    try:
        lang = get_lang(file_path)
        for no, line in iter_code_lines(read_lines(file_path), lang):
            if SQL_CONTEXT_RE.search(line):
                continue
            severity = None

            # 1) weak literal assigned to a password variable
            for name, value in iter_assignments(line):
                if not is_password_name(name) or is_placeholder(value) or is_template(value):
                    continue
                weak, sev = is_weak_password(value)
                if weak:
                    severity = sev
                    break

            # 2) weak literal compared against a password
            if severity is None:
                for rx in COMPARE_RE:
                    m = rx.search(line)
                    if m and not is_template(m.group(1)):
                        weak, sev = is_weak_password(m.group(1))
                        if weak:
                            severity = "High"
                            break

            # 3) password policy that accepts short passwords
            if severity is None:
                for rx in POLICY_LEN_RE:
                    m = rx.search(line)
                    if m and _accepted_min(m.group(1), int(m.group(2))) < MIN_OK_LENGTH:
                        severity = "Medium"
                        break
            if severity is None:
                m = POLICY_CONST_RE.search(line)
                if m and int(m.group(1)) < MIN_OK_LENGTH:
                    severity = "Medium"

            if severity:
                issues.append(make_issue("Weak Password", severity, file_path, no, line))
    except Exception as e:
        print(f"Error scanning {file_path}: {e}")
    return issues
