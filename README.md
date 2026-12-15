# amd-ssh-bridge

Zero-secret SSH-over-WebSocket bootstrap for AMD OneClick Notebook Pods (`dropbear -W 1048576` + FIFO Tornado WS bridge + `rc-tunnel`).

## Usage (inside AMD OneClick JupyterLab terminal)

```bash
rm -rf /tmp/b && git clone --depth 1 https://github.com/ayanami-desu/amd-ssh-bridge.git /tmp/b && bash /tmp/b/amd-ssh-bridge.sh
```

Fetches SSH public keys directly from `https://github.com/<user>.keys` (defaults to `ayanami-desu`, override via arg1) and generates a fresh 256-bit random WebSocket token per instance.
