#/bin/sh

#start mcp server tools
uvx mcpo --port 8000 --config /mnt/Public/Projects/mcp_servers/cline_mcp_settings_open-webui.json

#start open webui
open-webui serve --port 3000
