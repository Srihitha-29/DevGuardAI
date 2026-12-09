import re

try:
    from .scan_utils import get_lang, read_lines, iter_code_lines, make_issue, mask_strings
except ImportError:
    from scan_utils import get_lang, read_lines, iter_code_lines, make_issue, mask_strings

EVAL_EXEC_RE = re.compile(r"(?<![\w.$])(eval|exec)\s*\(")
EVAL_ONLY_RE = re.compile(r"(?<![\w.$])eval\s*\(")
NEW_FUNCTION_RE = re.compile(r"\bnew\s+Function\s*\(")


def detect_eval_exec(file_path):
    """Python: eval/exec. JavaScript/TypeScript: eval, new Function. PHP: eval.
    (JS exec() and PHP exec() are shell commands, reported as Command Injection.)"""
    issues = []
    lang = get_lang(file_path)
    if lang not in ("py", "js", "php"):
        return issues

    for no, line in iter_code_lines(read_lines(file_path), lang):
        stripped = line.strip()
        if stripped.startswith(("def ", "function ", "async def ")):
            continue
        masked = mask_strings(line)
        if lang == "py":
            hit = EVAL_EXEC_RE.search(masked)
        elif lang == "js":
            hit = EVAL_ONLY_RE.search(masked) or NEW_FUNCTION_RE.search(masked)
        else:
            hit = EVAL_ONLY_RE.search(masked)
        if hit:
            issues.append(make_issue("Dangerous eval()/exec()", "High", file_path, no, line))
    return issues
