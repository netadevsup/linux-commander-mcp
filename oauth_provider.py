import hashlib, hmac, json, os, secrets, sqlite3, time
from pathlib import Path
from urllib.parse import urlencode
from pydantic import AnyUrl
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.server.auth.provider import (AuthorizationParams, AuthorizationCode, RefreshToken, AccessToken, TokenError, AuthorizeError, RegistrationError)

BASE = Path.home() / ".linux-commander-mcp"
BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
DB = BASE / "oauth.sqlite3"
ADMIN = BASE / "oauth-admin.json"
ISSUER = "https://18-198-41-155.sslip.io"
RESOURCE = "https://18-198-41-155.sslip.io/"

def db():
    c=sqlite3.connect(DB, timeout=15)
    c.row_factory=sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY, data TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, data TEXT NOT NULL, created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS codes(code TEXT PRIMARY KEY, data TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS access(token TEXT PRIMARY KEY, data TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS refresh(token TEXT PRIMARY KEY, data TEXT NOT NULL);
    """)
    os.chmod(DB,0o600)
    return c

class SeparateOAuthProvider:
    def __init__(self): db().close()

    async def get_client(self, client_id):
        c=db()
        try:
            r=c.execute("SELECT data FROM clients WHERE id=?",(client_id,)).fetchone()
            return OAuthClientInformationFull.model_validate_json(r["data"]) if r else None
        finally: c.close()

    async def register_client(self, client_info):
        if not client_info.redirect_uris: raise RegistrationError("invalid_redirect_uri","At least one redirect URI is required")
        c=db()
        try: c.execute("INSERT INTO clients VALUES(?,?)",(client_info.client_id,client_info.model_dump_json())); c.commit()
        finally: c.close()

    async def authorize(self, client, params):
        if params.resource and params.resource.rstrip("/") != RESOURCE.rstrip("/"):
            raise AuthorizeError("invalid_request","Unexpected resource")
        tx=secrets.token_urlsafe(32)
        data={"client_id":client.client_id,"state":params.state,"scopes":params.scopes or ["mcp"],"challenge":params.code_challenge,"redirect_uri":str(params.redirect_uri),"explicit":params.redirect_uri_provided_explicitly,"resource":RESOURCE}
        c=db()
        try: c.execute("INSERT INTO pending VALUES(?,?,?)",(tx,json.dumps(data),int(time.time()))); c.commit()
        finally: c.close()
        return ISSUER + "/oauth/login?" + urlencode({"tx":tx})

    async def finish_authorization(self, tx, subject):
        c=db()
        try:
            r=c.execute("SELECT data,created FROM pending WHERE id=?",(tx,)).fetchone()
            if not r or time.time()-r["created"]>600: return None
            d=json.loads(r["data"]); c.execute("DELETE FROM pending WHERE id=?",(tx,))
            code=secrets.token_urlsafe(48)
            ac={"code":code,"scopes":d["scopes"],"expires_at":time.time()+300,"client_id":d["client_id"],"code_challenge":d["challenge"],"redirect_uri":d["redirect_uri"],"redirect_uri_provided_explicitly":d["explicit"],"resource":d["resource"],"subject":subject}
            c.execute("INSERT INTO codes VALUES(?,?)",(code,json.dumps(ac))); c.commit()
            return d["redirect_uri"] + ("&" if "?" in d["redirect_uri"] else "?") + urlencode({"code":code,**({"state":d["state"]} if d["state"] else {})})
        finally: c.close()

    async def load_authorization_code(self, client, code):
        c=db()
        try:
            r=c.execute("SELECT data FROM codes WHERE code=?",(code,)).fetchone()
            if not r:return None
            d=json.loads(r["data"])
            if d["client_id"] != client.client_id:return None
            return AuthorizationCode(**d)
        finally:c.close()

    async def exchange_authorization_code(self, client, authorization_code):
        c=db()
        try:
            r=c.execute("SELECT data FROM codes WHERE code=?",(authorization_code.code,)).fetchone()
            if not r: raise TokenError("invalid_grant","Authorization code already used")
            c.execute("DELETE FROM codes WHERE code=?",(authorization_code.code,))
            access=secrets.token_urlsafe(48); refresh=secrets.token_urlsafe(64); now=int(time.time())
            a=AccessToken(token=access,client_id=client.client_id,scopes=authorization_code.scopes,expires_at=now+3600,resource=authorization_code.resource,subject=authorization_code.subject)
            f=RefreshToken(token=refresh,client_id=client.client_id,scopes=authorization_code.scopes,expires_at=now+2592000,resource=authorization_code.resource,subject=authorization_code.subject)
            c.execute("INSERT INTO access VALUES(?,?)",(access,a.model_dump_json()))
            c.execute("INSERT INTO refresh VALUES(?,?)",(refresh,f.model_dump_json())); c.commit()
            return OAuthToken(access_token=access,expires_in=3600,refresh_token=refresh,scope=" ".join(a.scopes))
        finally:c.close()

    async def load_refresh_token(self, client, token):
        c=db()
        try:
            r=c.execute("SELECT data FROM refresh WHERE token=?",(token,)).fetchone()
            if not r:return None
            d=json.loads(r["data"])
            if d["client_id"]!=client.client_id:return None
            return RefreshToken(**d)
        finally:c.close()

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        c=db()
        try:
            r=c.execute("SELECT data FROM refresh WHERE token=?",(refresh_token.token,)).fetchone()
            if not r: raise TokenError("invalid_grant","Refresh token already used")
            c.execute("DELETE FROM refresh WHERE token=?",(refresh_token.token,))
            access=secrets.token_urlsafe(48); new_refresh=secrets.token_urlsafe(64); now=int(time.time())
            a=AccessToken(token=access,client_id=client.client_id,scopes=scopes,expires_at=now+3600,resource=refresh_token.resource,subject=refresh_token.subject)
            f=RefreshToken(token=new_refresh,client_id=client.client_id,scopes=scopes,expires_at=now+2592000,resource=refresh_token.resource,subject=refresh_token.subject)
            c.execute("INSERT INTO access VALUES(?,?)",(access,a.model_dump_json()))
            c.execute("INSERT INTO refresh VALUES(?,?)",(new_refresh,f.model_dump_json())); c.commit()
            return OAuthToken(access_token=access,expires_in=3600,refresh_token=new_refresh,scope=" ".join(scopes))
        finally:c.close()

    async def load_access_token(self, token):
        c=db()
        try:
            r=c.execute("SELECT data FROM access WHERE token=?",(token,)).fetchone()
            if not r:return None
            a=AccessToken.model_validate_json(r["data"])
            if a.expires_at and a.expires_at < time.time(): return None
            return a
        finally:c.close()

    async def revoke_token(self, token):
        c=db()
        try:
            if isinstance(token,AccessToken):
                c.execute("DELETE FROM access WHERE token=?",(token.token,))
                rows=c.execute("SELECT token,data FROM refresh").fetchall()
                for row in rows:
                    d=json.loads(row["data"])
                    if d.get("client_id")==token.client_id and d.get("subject")==token.subject:
                        c.execute("DELETE FROM refresh WHERE token=?",(row["token"],))
            else:
                c.execute("DELETE FROM refresh WHERE token=?",(token.token,))
                rows=c.execute("SELECT token,data FROM access").fetchall()
                for row in rows:
                    d=json.loads(row["data"])
                    if d.get("client_id")==token.client_id and d.get("subject")==token.subject:
                        c.execute("DELETE FROM access WHERE token=?",(row["token"],))
            c.commit()
        finally: c.close()


    def consent_signature(self, tx, username):
        key_path=BASE/"oauth-signing.key"
        if not key_path.exists():
            try:
                fd=os.open(key_path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                with os.fdopen(fd,"wb") as f: f.write(secrets.token_bytes(32))
            except FileExistsError: pass
        key=key_path.read_bytes()
        return hmac.new(key,(tx+"|"+username).encode(),hashlib.sha256).hexdigest()

    def verify_consent_signature(self, tx, username, signature):
        return hmac.compare_digest(self.consent_signature(tx,username),signature)

    def pending_client_name(self, tx):
        c=db()
        try:
            r=c.execute("SELECT data FROM pending WHERE id=?",(tx,)).fetchone()
            if not r:return None
            d=json.loads(r["data"])
            client=c.execute("SELECT data FROM clients WHERE id=?",(d["client_id"],)).fetchone()
            if not client:return None
            return json.loads(client["data"]).get("client_name") or "MCP client"
        finally:c.close()

    def verify_admin(self, username, password):
        try:
            a=json.loads(ADMIN.read_text())
            if not hmac.compare_digest(username,a["username"]): return False
            salt=bytes.fromhex(a["salt"])
            got=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,600000).hex()
            return hmac.compare_digest(got,a["hash"])
        except Exception:return False

provider = SeparateOAuthProvider()
