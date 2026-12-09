import re

try:
    from .scan_utils import (get_lang, read_lines, iter_code_lines, make_issue,
                             mask_strings, call_args, is_dynamic)
except ImportError:
    from scan_utils import (get_lang, read_lines, iter_code_lines, make_issue,
                            mask_strings, call_args, is_dynamic)

# (languages, regex on the line with strings masked, mode)
#   dynamic -> flag when the argument is built from variables / concatenation
#   shell   -> flag when shell=True AND the command is dynamic
#   pb      -> Java ProcessBuilder: dynamic AND going through a shell or concatenated
PATTERNS = [
    ({"py"}, re.compile(r"(?<![\w.])os\.(?:system|popen)\s*\("), "dynamic"),
    ({"py"}, re.compile(r"(?<![\w.])(?:subprocess|commands)\.(?:getoutput|getstatusoutput)\s*\("), "dynamic"),
    ({"py"}, re.compile(r"(?<![\w.])asyncio\.create_subprocess_shell\s*\("), "dynamic"),
    ({"py"}, re.compile(
        r"(?<![\w.])(?:subprocess\.(?:call|run|Popen|check_output|check_call)|Popen|check_output|check_call)\s*\("), "shell"),
    ({"java"}, re.compile(r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\("), "dynamic"),
    ({"java"}, re.compile(r"new\s+ProcessBuilder\s*\("), "pb"),
    ({"c"}, re.compile(r"(?<![\w.>])(?:std::)?(?:system|popen)\s*\("), "dynamic"),
    ({"js"}, re.compile(r"(?<![\w])child_process\s*\.\s*(?:exec|execSync)\s*\("), "dynamic"),
    ({"js"}, re.compile(r"(?<![\w.])(?:exec|execSync)\s*\("), "js_bare"),
    ({"php"}, re.compile(r"(?<![\w$>:])(?:shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)\s*\("), "dynamic"),
]

SHELL_WORD_RE = re.compile(r"""["'](?:sh|bash|cmd|cmd\.exe|/bin/sh|/bin/bash|-c|/c)["']""")
TRAILING_KWARGS_RE = re.compile(r",\s*[A-Za-z_]\w*\s*=\s*[^,]+")


def detect_command_injection(file_path):
    issues = []
    lang = get_lang(file_path)
    lines = read_lines(file_path)
    has_child_process = any("child_process" in l for l in lines)
    code = list(iter_code_lines(lines, lang))

    for idx, (no, text) in enumerate(code):
        masked = mask_strings(text)
        window = " ".join(t for _, t in code[idx:idx + 4])
        for langs, regex, mode in PATTERNS:
            if lang != "unknown" and lang not in langs:
                continue
            m = regex.search(masked)
            if not m:
                continue
            if mode == "js_bare" and not has_child_process:
                continue
            args = call_args(window, m.end())
            flagged = False
            if mode in ("dynamic", "js_bare"):
                flagged = is_dynamic(args, lang)
            elif mode == "shell":
                flagged = (re.search(r"shell\s*=\s*True", args) is not None
                           and is_dynamic(TRAILING_KWARGS_RE.sub("", args), lang))
            elif mode == "pb":
                flagged = is_dynamic(args, lang) and (
                    SHELL_WORD_RE.search(args) is not None or "+" in args)
            if flagged:
                issues.append(make_issue("Command Injection", "High", file_path, no, text))
                break
    return issues
