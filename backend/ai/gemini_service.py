"""
Hybrid AI role in DevGuardAI:
1. explain_vulnerability() - explains + suggests a fix for a vulnerability
   type the regex scanner already caught.
2. review_file() - ONE call per file that (a) checks each scanner finding in
   context (real / false positive / uncertain) and (b) looks for gaps the
   scanner's fixed patterns can't catch (missing authorization, input
   validation, token handling, sensitive data in logs, ...).
   audit_code() is kept as a thin wrapper that returns only the new findings.

Reliability features: retry with backoff on rate limits, a pause ("circuit
breaker") after repeated failure so one outage does not trigger dozens of
failing calls, an in-memory cache, and validation of AI output against the
real file so invented findings or wrong line numbers are dropped.
"""

import hashlib
import json
import logging
import os
import random
import re
import threading
import time

from google import genai
from google.genai import types
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(BASE_DIR, ".env"))

logger = logging.getLogger("devguard.ai")

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

# One slow/stuck call must not hang the whole /upload request.
client = None
if GEMINI_API_KEY:
    try:
        client = genai.Client(
            api_key=GEMINI_API_KEY,
            http_options=types.HttpOptions(timeout=45_000),  # 45s, in ms
        )
    except Exception:
        client = None

MODEL_NAME = os.getenv("GEMINI_MODEL", "gemini-3.6-flash")

MAX_RETRIES = 2            # 3 attempts in total
MAX_RETRY_WAIT = 20.0      # never sleep longer than this between attempts (seconds)
BREAKER_SECONDS = 60       # pause all AI calls this long after a final failure
MAX_AUDIT_CHARS = 12_000   # source characters sent per file
PROMPT_VERSION = "v3"
VERDICTS = ("real", "false_positive", "uncertain")


class AIUnavailableError(Exception):
    """Raised when the Gemini call itself couldn't be completed (quota
    exhausted, rate-limited, not configured, ...) - as opposed to the model
    running fine and simply reporting no findings. Callers must not treat
    this the same as a clean result."""
    pass


# ---------------------------------------------------------------
# Error classification, retry and circuit breaker
# ---------------------------------------------------------------
_lock = threading.Lock()
_blocked_until = 0.0


def _is_quota_or_rate_limit_error(exc: Exception) -> bool:
    text = str(exc)
    return "429" in text or "RESOURCE_EXHAUSTED" in text or "quota" in text.lower()


def _is_daily_quota(exc: Exception) -> bool:
    return bool(re.search(r"per\s*day|PerDay|daily", str(exc), re.I))


def _is_retryable(exc: Exception) -> bool:
    text = str(exc)
    return bool(
        re.search(r"\b(429|500|502|503|504)\b", text)
        or re.search(r"RESOURCE_EXHAUSTED|UNAVAILABLE|overloaded|DEADLINE_EXCEEDED|timed out|timeout",
                     text, re.I)
    )


def _retry_delay(exc: Exception):
    """Seconds the API asked us to wait ('retry in 23.4s' / retryDelay: '23s')."""
    m = re.search(r"retry(?:Delay)?[^0-9]{0,20}(\d+(?:\.\d+)?)\s*s", str(exc), re.I)
    return float(m.group(1)) if m else None


def _breaker_open() -> bool:
    return time.time() < _blocked_until


def _open_breaker(seconds: float = BREAKER_SECONDS) -> None:
    global _blocked_until
    with _lock:
        _blocked_until = time.time() + seconds


def reset_breaker() -> None:
    global _blocked_until
    with _lock:
        _blocked_until = 0.0


def _generate(prompt: str, config=None):
    """One Gemini call with retry/backoff. Raises AIUnavailableError when the
    service cannot be used right now; other errors propagate unchanged."""
    if client is None:
        raise AIUnavailableError("GEMINI_API_KEY is not configured")
    if _breaker_open():
        raise AIUnavailableError("AI temporarily paused after repeated errors")

    last = None
    for attempt in range(MAX_RETRIES + 1):
        try:
            kwargs = {"model": MODEL_NAME, "contents": prompt}
            if config is not None:
                kwargs["config"] = config
            return client.models.generate_content(**kwargs)
        except Exception as e:
            if not _is_retryable(e):
                raise
            last = e
            if _is_daily_quota(e) or attempt == MAX_RETRIES:
                break
            if re.search(r"timed out|timeout|DEADLINE_EXCEEDED", str(e), re.I) and attempt >= 1:
                break  # a request that already timed out twice will not recover
            wait = _retry_delay(e)
            if wait is None:
                wait = (2 ** (attempt + 1)) + random.random()
            if wait > MAX_RETRY_WAIT:
                break
            logger.warning("Gemini busy (%s); retrying in %.1fs", type(e).__name__, wait)
            time.sleep(wait)

    _open_breaker()
    raise AIUnavailableError(str(last)) from last


# ---------------------------------------------------------------
# Cache (in memory, shared by all requests in this process)
# ---------------------------------------------------------------
_cache = {}
_CACHE_MAX = 500


def _key(*parts) -> str:
    raw = "|".join([MODEL_NAME, PROMPT_VERSION] + [str(p) for p in parts])
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()


def _cache_get(key):
    with _lock:
        return _cache.get(key)


def _cache_put(key, value):
    with _lock:
        if len(_cache) >= _CACHE_MAX:
            _cache.pop(next(iter(_cache)))
        _cache[key] = value


# ---------------------------------------------------------------
# Static guidance used when the AI cannot be reached
# ---------------------------------------------------------------
FALLBACK = {
    "SQL Injection": {
        "explanation": "This query is built by concatenating input directly into SQL, letting an attacker inject their own SQL and read, modify, or delete data they shouldn't have access to.",
        "secure_fix": "Use a parameterized query / prepared statement instead of string concatenation.",
        "prevention_tips": [
            "Use parameterized queries or an ORM for all database access.",
            "Never build SQL by concatenating user input.",
        ],
    },
    "Hardcoded Secret": {
        "explanation": "An API key, token, or credential is embedded directly in source code. Anyone with access to the repo (or a leaked build) can steal and misuse it.",
        "secure_fix": "Load the value from an environment variable instead of hardcoding it.",
        "prevention_tips": [
            "Store secrets in environment variables or a secrets manager, never in source.",
            "Rotate any credential that was ever committed to version control.",
        ],
    },
    "Weak Password": {
        "explanation": "A weak or common password is hardcoded in source, or the password policy accepts very short passwords. Hardcoded credentials can't be rotated and are trivially guessable.",
        "secure_fix": "Remove the hardcoded value and require a strong password (at least 8 characters, ideally 12+) set at runtime/configuration.",
        "prevention_tips": [
            "Never hardcode credentials in source code.",
            "Enforce a minimum password strength policy wherever passwords are set.",
        ],
    },
    "Insecure HTTP URL": {
        "explanation": "This request uses plaintext HTTP, exposing data in transit to interception or tampering.",
        "secure_fix": "Change the URL scheme from http:// to https://.",
        "prevention_tips": [
            "Use HTTPS for all network requests.",
            "Never disable TLS certificate verification (for example verify=False).",
        ],
    },
    "Command Injection": {
        "explanation": "This calls out to the shell/interpreter with data that could be attacker-controlled, allowing arbitrary command execution.",
        "secure_fix": "Avoid shell=True / Runtime.exec() with dynamic input; use an argument list and validate/allow-list values.",
        "prevention_tips": [
            "Never pass unsanitized input to a shell or interpreter.",
            "Prefer library calls over shelling out where possible.",
        ],
    },
    "Dangerous eval()/exec()": {
        "explanation": "eval()/exec() run arbitrary code built from a string at runtime. If any part of that string comes from user input, it allows arbitrary code execution.",
        "secure_fix": "Replace eval()/exec() with a safe alternative: ast.literal_eval only for literal data (it cannot evaluate arithmetic like 2+3), a restricted expression parser such as simpleeval for math, or an explicit dispatch table for logic.",
        "prevention_tips": [
            "Avoid eval()/exec() entirely where a safer alternative exists.",
            "If unavoidable, strictly validate and sandbox the input.",
        ],
    },
}


def _fallback(issue_type: str) -> dict:
    return FALLBACK.get(issue_type, {
        "explanation": "This pattern is commonly associated with a security risk.",
        "secure_fix": "Review secure coding guidance for this vulnerability class.",
        "prevention_tips": ["Review and remediate this finding manually."],
    })


def fallback_explanation(issue_type: str) -> dict:
    """Public: static explanation, fix and tips for a vulnerability type."""
    return _fallback(issue_type)


# ---------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------
def _load_json(text: str):
    cleaned = (text or "").strip().replace("```json", "").replace("```", "").strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start != -1 and end > start:
            return json.loads(cleaned[start:end + 1])
        raise


def _parse(text: str) -> dict:
    data = _load_json(text)
    return {
        "explanation": data.get("explanation", ""),
        "secure_fix": data.get("secure_fix", ""),
        "prevention_tips": data.get("prevention_tips", []) or [],
    }


# ---------------------------------------------------------------
# 1. Explanations (one per vulnerability type, cached)
# ---------------------------------------------------------------
def explain_vulnerability(issue_type: str, code_snippet: str) -> dict:
    """
    Returns {"explanation", "secure_fix", "prevention_tips"}.
    Raises AIUnavailableError when the AI cannot be reached (callers then use
    fallback_explanation()); returns static guidance if the reply is unusable.
    """
    key = _key("explain", issue_type, code_snippet)
    cached = _cache_get(key)
    if cached is not None:
        return cached

    prompt = f"""You are an expert cybersecurity code auditor.

Vulnerability type: {issue_type}

Vulnerable code:
{code_snippet}

Return ONLY valid JSON in this exact format:
{{
  "explanation": "2-3 sentences on why this is risky",
  "secure_fix": "a short corrected code snippet or concrete fix",
  "prevention_tips": ["tip 1", "tip 2"]
}}
"""
    config = types.GenerateContentConfig(response_mime_type="application/json")
    try:
        response = _generate(prompt, config)
        result = _parse(response.text)
        if not result["explanation"]:
            return _fallback(issue_type)
    except AIUnavailableError:
        raise
    except Exception as e:
        logger.warning("explain_vulnerability fell back to static text: %s", e)
        return _fallback(issue_type)

    _cache_put(key, result)
    return result


# ---------------------------------------------------------------
# 2. Per-file review: verify scanner findings + look for new gaps
# ---------------------------------------------------------------
def _norm(text: str) -> str:
    return " ".join((text or "").split())


def _match(snippet: str, line_text: str) -> bool:
    t = _norm(line_text)
    return bool(t) and (snippet[:60] in t or (len(t) >= 8 and t in snippet))


def _locate(code_snippet: str, line_hint, lines):
    """Find the real line number of a snippet the model quoted, or None if it
    does not exist in the file (invented finding)."""
    first = (code_snippet or "").split("\n")[0]
    snippet = _norm(first)
    if len(snippet) < 3:
        return None
    if isinstance(line_hint, int):
        for off in (0, -1, 1, -2, 2):
            n = line_hint + off
            if 1 <= n <= len(lines) and _match(snippet, lines[n - 1]):
                return n
    for n, text in enumerate(lines, 1):
        if _match(snippet, text):
            return n
    return None


def _clean_severity(value) -> str:
    v = str(value or "").strip().lower()
    return {"high": "High", "critical": "High", "medium": "Medium", "low": "Low"}.get(v, "Medium")


def review_file(file_path: str, code_text: str, scanner_findings=None) -> dict:
    """
    One call per file.

    scanner_findings: optional list of {"type", "line", "code"} from the
    regex scanner; the model judges each one in context.

    Returns {
      "parsed":   bool,   # False if the reply could not be used
      "verdicts": {index_in_scanner_findings: {"verdict", "reason"}},
      "findings": [ {type, severity, file, line, code, ai_explanation,
                     secure_fix, source="ai"} ]   # validated against the file
    }
    Raises AIUnavailableError when the AI could not be used at all.
    """
    scanner_findings = scanner_findings or []
    name = os.path.basename(file_path)
    result = {"parsed": True, "verdicts": {}, "findings": []}

    if client is None:
        raise AIUnavailableError("GEMINI_API_KEY is not configured")
    if not (code_text or "").strip():
        return result

    # Number the lines so the model can cite exact line numbers.
    all_lines = code_text.split("\n")
    numbered, used = [], 0
    for i, text in enumerate(all_lines, 1):
        row = f"{i}: {text}"
        if used + len(row) + 1 > MAX_AUDIT_CHARS:
            break
        numbered.append(row)
        used += len(row) + 1
    shown = len(numbered)

    to_check = [
        {"id": i, "type": f.get("type"), "line": f.get("line"), "code": str(f.get("code", ""))[:200]}
        for i, f in enumerate(scanner_findings)
        if isinstance(f.get("line"), int) and f["line"] <= shown
    ]

    key = _key("review", name, code_text[:MAX_AUDIT_CHARS], json.dumps(to_check, sort_keys=True))
    cached = _cache_get(key)
    if cached is not None:
        return cached

    check_block = ""
    if to_check:
        check_block = f"""
TASK 1 - Check the automated tool's findings in context. For each one decide:
  "real"           - the flagged line is genuinely risky as written
  "false_positive" - it is safe in context (constant input, parameterized, test data, placeholder, ...)
  "uncertain"      - cannot tell from this file alone (depends on code elsewhere)
Judge only from the code shown. When suggesting a replacement for eval()/exec(), do not recommend
ast.literal_eval for arithmetic or logic: it only parses literal values and fails on expressions
such as 2+3; suggest a restricted expression parser or an explicit operator whitelist instead.
For each finding give a one-sentence "reason" that names the
actual variable or call on that line. When the verdict is "real", also give a "fix": the corrected
line(s) of code for THAT line (or one short sentence if a code fix is not possible). Leave "fix"
empty for "false_positive" and "uncertain".

Findings from the tool:
{json.dumps(to_check, indent=1)}
"""

    prompt = f"""You are a senior software engineer performing a routine secure-coding
code review on your own team's file, {name}, before it ships. This is a
standard defensive code-quality review, the same kind every team runs on its
own code before a release.

The file is shown with line numbers in the form "N: code". Some credential
values were replaced with <REDACTED>.
{check_block}
{"TASK 2" if to_check else "TASK"} - Look for other secure-coding gaps a simple pattern checker would miss. A
separate tool already reports SQL injection, hardcoded secrets, weak passwords,
insecure HTTP, command injection and eval/exec misuse, so skip those. Examples
of what to flag: missing input validation, missing authorization checks on
sensitive operations, insecure session or token handling, error handling that
leaks internal details, sensitive data (passwords, tokens, PII) written to
logs/console in plaintext. Quote the exact line. If the file is fine, return an
empty list.

Code:
{chr(10).join(numbered)}

Respond with ONLY valid JSON in this exact format:
{{
  "verdicts": [ {{"id": 0, "verdict": "real" | "false_positive" | "uncertain", "reason": "one sentence", "fix": "corrected line(s) or empty"}} ],
  "findings": [
    {{
      "type": "short, descriptive name for the gap",
      "severity": "High" | "Medium" | "Low",
      "line": <line number>,
      "code": "the exact relevant line",
      "explanation": "2-3 sentences on why this matters",
      "secure_fix": "a short corrected approach or code snippet"
    }}
  ]
}}
"""

    safety_settings = [
        types.SafetySetting(
            category=types.HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT,
            threshold=types.HarmBlockThreshold.BLOCK_ONLY_HIGH,
        ),
    ]
    config = types.GenerateContentConfig(
        safety_settings=safety_settings,
        response_mime_type="application/json",
    )

    try:
        response = _generate(prompt, config)
    except AIUnavailableError:
        raise
    except Exception as e:
        logger.warning("review_file failed for %s: %s: %s", name, type(e).__name__, e)
        result["parsed"] = False
        return result

    if not response.candidates:
        logger.warning("review_file: no candidates for %s (blocked or empty)", name)
        result["parsed"] = False
        return result

    try:
        data = _load_json(response.text)
    except (json.JSONDecodeError, ValueError, AttributeError):
        logger.warning("review_file: reply for %s was not valid JSON", name)
        result["parsed"] = False
        return result

    # ---- verdicts on scanner findings ----
    valid_ids = {t["id"] for t in to_check}
    for v in data.get("verdicts", []) or []:
        try:
            idx = int(v.get("id"))
        except (TypeError, ValueError):
            continue
        if idx not in valid_ids:
            continue
        verdict = str(v.get("verdict", "")).strip().lower().replace(" ", "_")
        if verdict not in VERDICTS:
            verdict = "uncertain"
        fix = str(v.get("fix", "") or "")[:500] if verdict == "real" else ""
        result["verdicts"][idx] = {"verdict": verdict, "reason": str(v.get("reason", ""))[:300], "fix": fix}

    # ---- new findings: keep only those that point at a real line ----
    seen = set()
    for f in data.get("findings", []) or []:
        if not isinstance(f, dict) or not f.get("type"):
            continue
        line_no = _locate(f.get("code", ""), f.get("line"), all_lines)
        if line_no is None:
            logger.info("Dropped unverifiable AI finding %r for %s", f.get("type"), name)
            continue
        dedupe = (str(f["type"]).lower(), line_no)
        if dedupe in seen:
            continue
        seen.add(dedupe)
        result["findings"].append({
            "type": str(f["type"])[:80],
            "severity": _clean_severity(f.get("severity")),
            "file": name,
            "line": line_no,
            "code": _norm(all_lines[line_no - 1])[:300],
            "ai_explanation": str(f.get("explanation", ""))[:600],
            "secure_fix": str(f.get("secure_fix", ""))[:600],
            "source": "ai",
        })

    _cache_put(key, result)
    return result


def audit_code(file_path: str, code_text: str) -> list:
    """Backward-compatible wrapper: returns only the new AI findings."""
    return review_file(file_path, code_text, None)["findings"]