# Linux Commander MCP

Self-hosted MCP server (shell, files, processes) with OAuth and audit logging.

## Restore (Ubuntu, Python 3.12, user `ubuntu`)
1. Clone to `/home/ubuntu/linux-commander-mcp`.
2. `python3 -m pip install --target lib -r requirements.txt` (needs pip).
3. `python3 -c 'import secrets;print(secrets.token_urlsafe(48))' > token && chmod 600 token`
4. `python3 setup_oauth_admin.py`
5. Copy `deploy/linux-commander-mcp.service` to `~/.config/systemd/user/`, then
   `chmod +x run.sh; loginctl enable-linger ubuntu; systemctl --user enable --now linux-commander-mcp`
6. Copy the nginx file to `/etc/nginx/sites-available/`, enable it, and issue a certificate with certbot.
7. If the hostname changes, update it in `server.py`, `oauth_provider.py` and the nginx file.

Not stored here: tokens, password hash, signing key, OAuth database, logs.
The extra route on dash.dusseldorf.group lives in the dashboard's nginx file and is not included.
