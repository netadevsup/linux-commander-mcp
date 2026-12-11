#!/usr/bin/env python3
import getpass, hashlib, json, os, secrets
from pathlib import Path
p=Path.home()/".linux-commander-mcp"/"oauth-admin.json"
p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
username=input("New MCP OAuth username: ").strip()
if len(username)<3: raise SystemExit("Username must be at least 3 characters")
pw=getpass.getpass("New MCP OAuth password (16+ characters): ")
if len(pw)<16: raise SystemExit("Password must be at least 16 characters")
if pw != getpass.getpass("Confirm password: "): raise SystemExit("Passwords do not match")
salt=secrets.token_bytes(32)
h=hashlib.pbkdf2_hmac("sha256",pw.encode(),salt,600000).hex()
tmp=p.with_suffix(".tmp")
tmp.write_text(json.dumps({"username":username,"salt":salt.hex(),"hash":h}))
os.chmod(tmp,0o600); tmp.replace(p); os.chmod(p,0o600)
print("Separate MCP OAuth administrator created.")
