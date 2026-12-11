#!/usr/bin/env python3
"""
linux-commander-mcp: a small self-hosted MCP server for a Linux box.

Tools: run_command, start_background, read_background, stop_background,
       read_file, write_file, edit_file, list_directory, search_files,
       list_processes, kill_process, system_info

Transports:
  python3 server.py --stdio                  (use over SSH; no network port at all)
  MCP_TOKEN=... python3 server.py --http     (streamable HTTP, bearer-token protected)

Env:
  MCP_ALLOWED_DIRS   colon-separated dirs the FILE tools may touch (default: $HOME)
  MCP_TOKEN          required for --http
  MCP_CMD_TIMEOUT    default command timeout, seconds (default 60)
  MCP_MAX_OUTPUT     max chars returned per call (default 100000)
  MCP_AUDIT_LOG      audit log path (default ~/.linux-commander-mcp/audit.log)

NOTE: run_command is a real shell. Path limits apply to the file tools only,
not to what a shell command can do. Treat the token like a root password.
"""
import argparse
import hmac
import json
import os
import platform
import shutil
import signal
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse

from mcp_audit import audited
from oauth_provider import provider

ISSUER_URL = "https://18-198-41-155.sslip.io"
RESOURCE_URL = "https://18-198-41-155.sslip.io/"
auth_settings = AuthSettings(
    issuer_url=ISSUER_URL,
    resource_server_url=RESOURCE_URL,
    validate_token_resource=True,
    required_scopes=["mcp"],
    client_registration_options=ClientRegistrationOptions(
        enabled=True, valid_scopes=["mcp"], default_scopes=["mcp"]
    ),
    revocation_options=RevocationOptions(enabled=True),
)
mcp = FastMCP(
    "linux-commander",
    auth=auth_settings,
    auth_server_provider=provider,
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["18-198-41-155.sslip.io", "18-198-41-155.sslip.io:443"],
        allowed_origins=["https://18-198-41-155.sslip.io"],
    ),
)

def session_cookie(username, expiry):
    key_path=provider.__class__.__module__
    return provider.consent_signature("session:"+str(expiry),username)

@mcp.custom_route("/oauth/login", methods=["GET"])
async def oauth_login(request: Request):
    tx=request.query_params.get("tx","")
    name=provider.pending_client_name(tx)
    if not name: return HTMLResponse("Authorization request expired. Return to Claude and try again.",status_code=400)
    return HTMLResponse("""<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>MCP sign in</title><style>body{font:16px system-ui;background:#f5f5f2;display:grid;place-items:center;min-height:90vh}.card{background:white;padding:32px;border-radius:16px;width:min(360px,85vw);box-shadow:0 8px 40px #0001}input,button{box-sizing:border-box;width:100%;padding:12px;margin:8px 0;border:1px solid #ccc;border-radius:8px}button{background:#20251f;color:white;cursor:pointer}</style><div class=card><h2>Düsseldorf MCP</h2><p>Sign in with your separate MCP credentials.</p><form method=post action=/oauth/login><input type=hidden name=tx value='"""+tx+"""'><label>Username</label><input name=username autocomplete=username required><label>Password</label><input name=password type=password autocomplete=current-password required><button>Sign in</button></form></div>""")

@mcp.custom_route("/oauth/login", methods=["POST"])
async def oauth_login_post(request: Request):
    form=await request.form()
    tx=str(form.get("tx","")); username=str(form.get("username","")); password=str(form.get("password",""))
    if not provider.pending_client_name(tx) or not provider.verify_admin(username,password):
        return HTMLResponse("Invalid credentials or expired request. <a href='/oauth/login?tx="+tx+"'>Try again</a>",status_code=401)
    expiry=int(time.time())+1800
    sig=provider.consent_signature("session:"+str(expiry),username)
    response=RedirectResponse("/oauth/consent?tx="+tx,status_code=303)
    response.set_cookie("mcp_oauth_session",username+"|"+str(expiry)+"|"+sig,httponly=True,secure=True,samesite="lax",max_age=1800,path="/oauth")
    return response

@mcp.custom_route("/oauth/consent", methods=["GET"])
async def oauth_consent(request: Request):
    tx=request.query_params.get("tx",""); name=provider.pending_client_name(tx)
    cookie=request.cookies.get("mcp_oauth_session","")
    try:
        username,expiry,sig=cookie.rsplit("|",2)
        valid=int(expiry)>=int(time.time()) and provider.verify_consent_signature("session:"+expiry,username,sig)
    except Exception: valid=False; username=""
    if not name: return HTMLResponse("Authorization request expired.",status_code=400)
    if not valid: return RedirectResponse("/oauth/login?tx="+tx,status_code=303)
    return HTMLResponse("<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><title>Authorize MCP</title><style>body{font:16px system-ui;background:#f5f5f2;display:grid;place-items:center;min-height:90vh}.card{background:white;padding:32px;border-radius:16px;width:min(380px,85vw)}button{padding:12px 20px;border:0;border-radius:8px;background:#20251f;color:white}a{margin-left:20px}</style><div class=card><h2>Authorize MCP access</h2><p><b>"+name+"</b> is requesting access to your Linux Commander MCP server.</p><p>Permissions: execute configured tools and access files permitted by server policy.</p><form method=post action=/oauth/consent><input type=hidden name=tx value='"+tx+"'><button name=decision value=approve>Approve access</button><button name=decision value=deny style='background:#777'>Deny</button></form><p>Signed in as "+username+"</p></div>")

@mcp.custom_route("/oauth/consent", methods=["POST"])
async def oauth_consent_post(request: Request):
    form=await request.form(); tx=str(form.get("tx","")); decision=str(form.get("decision","deny"))
    cookie=request.cookies.get("mcp_oauth_session","")
    try:
        username,expiry,sig=cookie.rsplit("|",2)
        valid=int(expiry)>=int(time.time()) and provider.verify_consent_signature("session:"+expiry,username,sig)
    except Exception: valid=False; username=""
    if not valid or not provider.pending_client_name(tx): return HTMLResponse("Session expired. Start again in Claude.",status_code=401)
    if decision!="approve": return HTMLResponse("Access denied. You may close this page.",status_code=403)
    target=await provider.finish_authorization(tx,username)
    if not target:return HTMLResponse("Authorization request expired.",status_code=400)
    response=RedirectResponse(target,status_code=303); response.delete_cookie("mcp_oauth_session",path="/oauth")
    return response

ALLOWED = [Path(p).expanduser().resolve()
           for p in os.environ.get("MCP_ALLOWED_DIRS", str(Path.home())).split(":") if p]
MAX_OUT = int(os.environ.get("MCP_MAX_OUTPUT", "100000"))
DEFAULT_TIMEOUT = int(os.environ.get("MCP_CMD_TIMEOUT", "60"))

_bg = {}  # id -> {"proc", "log", "cmd"}


# ---------- helpers ----------
def clip(s: str) -> str:
    if len(s) <= MAX_OUT:
        return s
    h = MAX_OUT // 2
    return s[:h] + f"\n...[truncated {len(s) - MAX_OUT} chars]...\n" + s[-h:]


def safe(path: str) -> Path:
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = ALLOWED[0] / p
    p = p.resolve()
    if not any(p == a or a in p.parents for a in ALLOWED):
        raise PermissionError(
            f"{p} is outside allowed dirs: {', '.join(map(str, ALLOWED))}")
    return p


# ---------- shell ----------
@mcp.tool()
@audited
def run_command(command: str, cwd: str = "", timeout: int = 0) -> str:
    """Run a shell command and return exit code, stdout and stderr.
    Use start_background for anything that runs longer than the timeout."""
    t = timeout or DEFAULT_TIMEOUT
    try:
        r = subprocess.run(command, shell=True, cwd=(str(safe(cwd)) if cwd else None),
                           capture_output=True, text=True, timeout=t,
                           executable="/bin/bash")
    except subprocess.TimeoutExpired as e:
        return clip(f"TIMEOUT after {t}s\nstdout:\n{e.stdout or ''}\nstderr:\n{e.stderr or ''}")
    return clip(f"exit_code: {r.returncode}\n--- stdout ---\n{r.stdout}\n--- stderr ---\n{r.stderr}")


@mcp.tool()
@audited
def start_background(command: str, cwd: str = "") -> str:
    """Start a long-running command. Returns a job id for read_background/stop_background."""
    jid = uuid.uuid4().hex[:8]
    log = tempfile.NamedTemporaryFile(prefix=f"mcpjob-{jid}-", suffix=".log", delete=False)
    proc = subprocess.Popen(command, shell=True, cwd=(str(safe(cwd)) if cwd else None),
                            stdout=log, stderr=subprocess.STDOUT,
                            executable="/bin/bash", start_new_session=True)
    _bg[jid] = {"proc": proc, "log": log.name, "cmd": command}
    return f"job {jid} started (pid {proc.pid})"


@mcp.tool()
@audited
def read_background(job_id: str, tail_lines: int = 200) -> str:
    """Show status and the last lines of output of a background job."""
    j = _bg.get(job_id)
    if not j:
        return f"unknown job {job_id}; known: {list(_bg)}"
    rc = j["proc"].poll()
    status = "running" if rc is None else f"exited {rc}"
    lines = Path(j["log"]).read_text(errors="replace").splitlines()[-tail_lines:]
    return clip(f"[{status}] {j['cmd']}\n" + "\n".join(lines))


@mcp.tool()
@audited
def stop_background(job_id: str) -> str:
    """Terminate a background job (SIGTERM to its process group)."""
    j = _bg.get(job_id)
    if not j:
        return f"unknown job {job_id}"
    try:
        os.killpg(os.getpgid(j["proc"].pid), signal.SIGTERM)
    except ProcessLookupError:
        pass
    return f"sent SIGTERM to job {job_id}"


# ---------- files ----------
@mcp.tool()
@audited
def read_file(path: str, offset: int = 0, limit: int = 2000) -> str:
    """Read a text file by line range (offset is 0-based)."""
    p = safe(path)
    lines = p.read_text(errors="replace").splitlines()
    chunk = lines[offset:offset + limit]
    head = f"[{p}: lines {offset + 1}-{offset + len(chunk)} of {len(lines)}]\n"
    return clip(head + "\n".join(chunk))


@mcp.tool()
@audited
def write_file(path: str, content: str, append: bool = False) -> str:
    """Create or overwrite a file (or append). Parent dirs are created."""
    p = safe(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a" if append else "w") as f:
        f.write(content)
    return f"wrote {len(content)} chars to {p}"


@mcp.tool()
@audited
def edit_file(path: str, old: str, new: str, replace_all: bool = False) -> str:
    """Replace exact text in a file. Fails if `old` is missing or ambiguous."""
    p = safe(path)
    text = p.read_text()
    n = text.count(old)
    if n == 0:
        return "ERROR: old text not found"
    if n > 1 and not replace_all:
        return f"ERROR: old text appears {n} times; add context or set replace_all"
    p.write_text(text.replace(old, new) if replace_all else text.replace(old, new, 1))
    return f"replaced {n if replace_all else 1} occurrence(s) in {p}"


@mcp.tool()
@audited
def list_directory(path: str = ".") -> str:
    """List a directory: type, size, name."""
    p = safe(path)
    out = []
    for e in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
        try:
            size = e.stat().st_size
        except OSError:
            size = -1
        out.append(f"{'d' if e.is_dir() else 'f'} {size:>12} {e.name}")
    return clip(f"{p}\n" + "\n".join(out))


@mcp.tool()
@audited
def search_files(path: str, name_glob: str = "", content: str = "", max_results: int = 200) -> str:
    """Find files by name glob and/or by text content (fixed-string grep)."""
    root = str(safe(path))
    if content:
        cmd = ["grep", "-rIn", "--fixed-strings", "-m", "5", content, root]
        if name_glob:
            cmd[2:2] = [f"--include={name_glob}"]
    else:
        cmd = ["find", root, "-name", name_glob or "*"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    lines = r.stdout.splitlines()[:max_results]
    return clip("\n".join(lines) or "no matches")


# ---------- processes / system ----------
@mcp.tool()
@audited
def list_processes(filter: str = "") -> str:
    """List processes (ps aux), optionally filtered by substring."""
    r = subprocess.run(["ps", "aux", "--sort=-%mem"], capture_output=True, text=True)
    lines = r.stdout.splitlines()
    if filter:
        lines = lines[:1] + [l for l in lines[1:] if filter.lower() in l.lower()]
    return clip("\n".join(lines[:200]))


@mcp.tool()
@audited
def kill_process(pid: int, signal_name: str = "TERM") -> str:
    """Send a signal (TERM, KILL, HUP, INT) to a pid."""
    sig = {"TERM": signal.SIGTERM, "KILL": signal.SIGKILL,
           "HUP": signal.SIGHUP, "INT": signal.SIGINT}.get(signal_name.upper())
    if sig is None:
        return "signal must be TERM, KILL, HUP or INT"
    os.kill(pid, sig)
    return f"sent {signal_name} to {pid}"


@mcp.tool()
@audited
def system_info() -> str:
    """Host, OS, load, memory and disk summary."""
    du = shutil.disk_usage("/")
    mem = {}
    try:
        for l in open("/proc/meminfo"):
            k, v = l.split(":")
            mem[k] = int(v.split()[0]) // 1024
    except OSError:
        pass
    return json.dumps({
        "host": platform.node(), "os": platform.platform(),
        "load": os.getloadavg(),
        "mem_total_mb": mem.get("MemTotal"), "mem_available_mb": mem.get("MemAvailable"),
        "disk_root_gb": {"total": du.total // 2**30, "free": du.free // 2**30},
        "allowed_dirs": [str(a) for a in ALLOWED],
    }, indent=2)


# ---------- transports ----------
class BearerAuth:
    """Pure-ASGI middleware: reject requests without the right bearer token."""
    def __init__(self, app, token):
        self.app, self.token = app, token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            got = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(got, b"Bearer " + self.token):
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"text/plain")]})
                await send({"type": "http.response.body", "body": b"unauthorized"})
                return
        await self.app(scope, receive, send)


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--stdio", action="store_true")
    g.add_argument("--http", action="store_true")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()

    if a.http:
        import uvicorn
        app = mcp.streamable_http_app()
        uvicorn.run(app, host=a.host, port=a.port, log_level="info")
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
