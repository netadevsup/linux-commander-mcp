# Install Linux Commander MCP on a new server

Free HTTPS hostname through [sslip.io](https://sslip.io): the IP `203.0.113.10` becomes
`203-0-113-10.sslip.io`. No registration or DNS setup.

**Warning:** this gives a connected AI client a shell on the server.
**Known flaw:** the approval page does not escape the OAuth client name. Until it is fixed,
only sign in from a connection you started yourself.

## 0. Requirements

- A Linux server with systemd (Ubuntu/Debian, Fedora/RHEL-family or Arch)
- A static public IPv4 address (a new IP means a new hostname)
- Inbound TCP 80 and 443 open, in the cloud firewall and on the server
- Python 3.10 or newer, and a user with sudo for the setup

## 1. Packages (as the sudo user)

Ubuntu / Debian:

    sudo apt update
    sudo apt install -y git curl python3 python3-venv nginx certbot python3-certbot-nginx

Fedora (on RHEL-family 9, enable EPEL first and add `python3.11`):

    sudo dnf install -y git curl python3 nginx certbot python3-certbot-nginx

Arch:

    sudo pacman -Syu git curl python nginx certbot certbot-nginx

Start nginx:

    sudo systemctl enable --now nginx

Firewall, only if one is active:

    sudo ufw allow 80,443/tcp
    # or
    sudo firewall-cmd --permanent --add-service={http,https} && sudo firewall-cmd --reload

## 2. Create a user for the service

    sudo useradd -m -s /bin/bash mcp
    sudo loginctl enable-linger mcp
    sudo -iu mcp

The MCP can do whatever this user can do. Do not give it sudo unless you need that.

## 3. Get the code (as `mcp`)

The repository is private, so make a read-only deploy key:

    mkdir -p ~/.ssh && chmod 700 ~/.ssh
    ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519
    cat ~/.ssh/id_ed25519.pub

Add that public key under the repository's Settings > Deploy keys, **without** write access. Then:

    git clone git@github.com:netadevsup/linux-commander-mcp.git ~/linux-commander-mcp
    cd ~/linux-commander-mcp

## 4. Set your hostname

    IP=$(curl -4 -s https://checkip.amazonaws.com)
    MCP_HOST="${IP//./-}.sslip.io"
    echo "$MCP_HOST"
    sed -i "s/18-198-41-155\.sslip\.io/$MCP_HOST/g" server.py oauth_provider.py deploy/nginx-linux-commander-mcp.conf

Write the hostname down; you need it again.

## 5. Python environment

On RHEL-family 9 use `python3.11` in the first command.

    python3 -m venv venv
    venv/bin/pip install -r requirements.txt

## 6. Start script and sign-in account

    cat > run.sh <<'EOF'
    #!/usr/bin/env bash
    cd "$(dirname "$(readlink -f "$0")")"
    export MCP_ALLOWED_DIRS="$HOME"
    exec venv/bin/python3 server.py --http --host 127.0.0.1 --port 8765
    EOF
    chmod +x run.sh
    venv/bin/python3 setup_oauth_admin.py

Use a unique password of at least 16 characters. `MCP_ALLOWED_DIRS` limits the file tools only,
not shell commands.

## 7. Service

    mkdir -p ~/.config/systemd/user
    cp deploy/linux-commander-mcp.service ~/.config/systemd/user/
    sed -i 's|^ExecStart=.*|ExecStart=%h/linux-commander-mcp/run.sh|' ~/.config/systemd/user/linux-commander-mcp.service
    export XDG_RUNTIME_DIR=/run/user/$(id -u)
    systemctl --user daemon-reload
    systemctl --user enable --now linux-commander-mcp
    systemctl --user status linux-commander-mcp --no-pager
    exit

## 8. Certificate and nginx (back as the sudo user)

    IP=$(curl -4 -s https://checkip.amazonaws.com)
    MCP_HOST="${IP//./-}.sslip.io"
    sudo certbot certonly --nginx -d "$MCP_HOST"

    sudo cp /home/mcp/linux-commander-mcp/deploy/nginx-linux-commander-mcp.conf /etc/nginx/conf.d/linux-commander-mcp.conf
    sudo sed -i -e '/options-ssl-nginx/d' -e 's|^\( *\)ssl_dhparam .*|\1ssl_protocols TLSv1.2 TLSv1.3;|' /etc/nginx/conf.d/linux-commander-mcp.conf
    sudo nginx -t && sudo systemctl reload nginx

- Arch: first add `include /etc/nginx/conf.d/*.conf;` inside the `http` block of `/etc/nginx/nginx.conf`.
- RHEL-family with SELinux: `sudo setsebool -P httpd_can_network_connect 1`

Check automatic renewal:

    sudo certbot renew --dry-run
    systemctl list-timers | grep -i certbot

If no timer is listed, enable one (`certbot-renew.timer` on Fedora and Arch).

## 9. Test

    curl -s -o /dev/null -w '%{http_code}\n' https://$MCP_HOST/.well-known/oauth-authorization-server   # 200
    curl -s -o /dev/null -w '%{http_code}\n' -X POST https://$MCP_HOST/mcp                              # 401

## 10. Connect Claude

Settings > Connectors > Add custom connector, URL `https://YOUR-HOSTNAME/`.
Sign in with the account from step 6 and approve. Then ask Claude to run `system_info`.

## Logs and maintenance (as `mcp`)

    sudo -iu mcp
    export XDG_RUNTIME_DIR=/run/user/$(id -u)
    tail -f ~/.linux-commander-mcp/audit.log
    journalctl --user -u linux-commander-mcp -f
    systemctl --user restart linux-commander-mcp

Update:

    cd ~/linux-commander-mcp && git stash && git pull && git stash pop
    venv/bin/pip install -r requirements.txt
    systemctl --user restart linux-commander-mcp

## Troubleshooting

| Problem | Check |
|---|---|
| certbot fails | Port 80 is open and the hostname matches the public IP |
| 502 Bad Gateway | The service is running; SELinux setting above |
| 421 or "Invalid Host header" | The hostname in `server.py` matches the URL |
| Sign-in loops or expires | The hostname in `oauth_provider.py` matches the URL |

## Remove

    sudo -u mcp XDG_RUNTIME_DIR=/run/user/$(id -u mcp) systemctl --user disable --now linux-commander-mcp
    sudo rm /etc/nginx/conf.d/linux-commander-mcp.conf && sudo systemctl reload nginx
    sudo certbot delete --cert-name YOUR-HOSTNAME
    sudo loginctl disable-linger mcp
    sudo userdel -r mcp
