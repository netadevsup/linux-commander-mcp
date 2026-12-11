#!/usr/bin/env bash
cd /home/ubuntu/linux-commander-mcp
export PYTHONPATH=/home/ubuntu/linux-commander-mcp/lib MCP_ALLOWED_DIRS=/ MCP_TOKEN=$(cat token)
exec python3 server.py --http --host 127.0.0.1 --port 8765
