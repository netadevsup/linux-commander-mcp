"""Audit logging: one 'start' and one 'end' record per tool call.
Written to a private daily-rotated file (90 days) and copied to stderr (system journal).
Command output and file contents are never logged."""
import functools, json, logging, os, re, sys, time, uuid
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.lowlevel.server import request_ctx

PATH = Path(os.environ.get("MCP_AUDIT_LOG", Path.home() / ".linux-commander-mcp" / "audit.log"))
HIDDEN = {"content", "old", "new"}  # file text: only the length is recorded
NAMES = r"[\w-]*(?:token|secret|passw(?:or)?d|passwd|pwd|api[_-]?key|private[_-]?key|authorization|cookie)[\w-]*"
RULES = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), "***PRIVATE KEY***"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 ***"),
    (re.compile(r"(?i)(" + NAMES + r"[\"']?\s*[=:]\s*)(?!(?:bearer|basic)\b)(\"[^\"]*\"|'[^']*'|[^\s\"';&|]+)"), r"\1***"),
    (re.compile(r"(?i)(--(?:password|passwd|token|secret|api-key)[ =])\S+"), r"\1***"),
    (re.compile(r"(\w+://[^/\s:@]+:)[^@\s/]+@"), r"\1***@"),
    (re.compile(r"\b(?:sk-|ghp_|github_pat_|tskey-|xox[abp]-|AKIA)[A-Za-z0-9_-]{8,}"), "***"),
]


class Private(TimedRotatingFileHandler):
    def _open(self):
        stream = super()._open()
        os.chmod(self.baseFilename, 0o600)
        return stream


def _logger():
    log = logging.getLogger("mcp.audit")
    log.setLevel(logging.INFO)
    log.propagate = False
    PATH.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(PATH.parent, 0o700)
    for handler, fmt in ((Private(PATH, when="midnight", backupCount=90, encoding="utf-8"), "%(message)s"),
                         (logging.StreamHandler(sys.stderr), "AUDIT %(message)s")):
        handler.setFormatter(logging.Formatter(fmt))
        log.addHandler(handler)
    return log


LOG = _logger()


def redact(text):
    for pattern, repl in RULES:
        text = pattern.sub(repl, text)
    return text if len(text) <= 8000 else text[:8000] + f"...[{len(text) - 8000} more chars]"


def clean(args):
    out = {}
    for key, value in args.items():
        if key in HIDDEN and isinstance(value, str) and not (key == "content" and "max_results" in args):
            out[key + "_chars"] = len(value)
        else:
            out[key] = redact(value) if isinstance(value, str) else value
    return out


def caller():
    info = {"client_id": None, "ip": None}
    try:
        token = get_access_token()
        if token:
            info["client_id"] = token.client_id
        request = request_ctx.get().request
        if request is not None:
            info["ip"] = request.headers.get("x-real-ip") or (request.client.host if request.client else None)
            info["forwarded_for"] = request.headers.get("x-forwarded-for")
    except LookupError:
        pass
    return info


def emit(record):
    try:
        LOG.info(json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **record}, default=str))
    except Exception as exc:  # logging must never break a tool
        print(f"audit failure: {exc}", file=sys.stderr)


def outcome(result):
    extra = {"status": "ok"}
    if isinstance(result, str):
        match = re.match(r"exit_code: (-?\d+)", result)
        if match:
            extra["exit_code"] = int(match.group(1))
            if extra["exit_code"]:
                extra["status"] = "error"
        elif result.startswith("TIMEOUT"):
            extra["status"] = "timeout"
        elif result.startswith(("ERROR:", "unknown job", "signal must be")):
            extra["status"] = "error"
    return extra


def audited(fn):
    names = fn.__code__.co_varnames[:fn.__code__.co_argcount]

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        # search_files has a 'content' search string, which is logged (redacted)
        bound = {**dict(zip(names, args)), **kwargs}
        if fn.__name__ == "search_files" and "content" in bound:
            bound["query"] = bound.pop("content")
        base = {"call": uuid.uuid4().hex[:12], "tool": fn.__name__}
        emit({**base, "event": "start", **caller(), "args": clean(bound)})
        began = time.monotonic()
        end = {"status": "exception"}
        try:
            result = fn(*args, **kwargs)
            end = outcome(result)
            return result
        except BaseException as exc:
            end = {"status": "exception", "error": redact(f"{type(exc).__name__}: {exc}")}
            raise
        finally:
            emit({**base, "event": "end", **end, "ms": int((time.monotonic() - began) * 1000)})

    return wrapper
