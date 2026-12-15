#!/usr/bin/env bash
# Self-contained bootstrap for AMD OneClick Notebook Pod SSH-over-WebSocket bridge.
# Zero secrets or hardcoded keys: fetches SSH public keys directly from GitHub
# (`https://github.com/<user>.keys`) and generates a fresh 256-bit random ws_token per instance.
#
# Usage inside AMD OneClick JupyterLab terminal:
#   git clone --depth 1 https://github.com/ayanami-desu/amd-ssh-bridge.git /tmp/b && bash /tmp/b/amd-ssh-bridge.sh
#   # Or specify another GitHub username:
#   bash /tmp/b/amd-ssh-bridge.sh <github_username>
set -euo pipefail

DIR="/workspace/.ssh-bridge"
GH_USER="${1:-${GH_USER:-ayanami-desu}}"
mkdir -p "$DIR/host_keys"

# 1. Load container runtime env (proxies, HF_*, FRP_BROKER_*, PATH) from PID 1 if missing
: > /etc/profile.d/amd-ssh-env.sh
if [ -r /proc/1/environ ]; then
  while IFS= read -r -d "" kv; do
    case "$kv" in
      PATH=*|VIRTUAL_ENV=*|HF_*=*|http_proxy=*|https_proxy=*|no_proxy=*|HTTP_PROXY=*|HTTPS_PROXY=*|NO_PROXY=*|FRP_BROKER_*=*)
        export "$kv"
        printf "export %s\n" "${kv%%=*}=$(printf %q "${kv#*=}")" >> /etc/profile.d/amd-ssh-env.sh
        ;;
    esac
  done < /proc/1/environ
fi

# 2. Fetch SSH public keys directly from https://github.com/<GH_USER>.keys (zero API rate limit)
if [ -n "${SSH_PUBKEY:-}" ]; then
  printf "%s\n" "$SSH_PUBKEY" > "$DIR/authorized_keys"
else
  /opt/venv/bin/python3 - "$GH_USER" "$DIR/authorized_keys" <<'PYKEY'
import sys, urllib.request
user, out_path = sys.argv[1], sys.argv[2]
url = f"https://github.com/{user}.keys"
req = urllib.request.Request(url, headers={"User-Agent": "amd-ssh-bridge"})
with urllib.request.urlopen(req, timeout=15) as r:
    lines = [l.strip() for l in r.read().decode("utf-8").splitlines() if l.strip()]
if not lines:
    sys.exit(f"ERROR: No SSH public keys found at {url}")
with open(out_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print(f"[Auth] Loaded {len(lines)} SSH public key(s) from {url}")
PYKEY
fi
mkdir -p /root/.ssh
chmod 700 /root/.ssh
chmod 600 "$DIR/authorized_keys"
ln -sf "$DIR/authorized_keys" /root/.ssh/authorized_keys

# 3. Generate persistent 256-bit random WebSocket path token if not present
if [ ! -s "$DIR/ws_token" ]; then
  /opt/venv/bin/python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$DIR/ws_token"
  chmod 600 "$DIR/ws_token"
fi

# 4. Install dropbear (lightweight SSH server supporting 1 MB receive window -W)
if ! command -v dropbear >/dev/null 2>&1 || ! command -v dropbearkey >/dev/null 2>&1; then
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dropbear-bin
fi

if [ ! -f "$DIR/host_keys/dropbear_ed25519_host_key" ]; then
  dropbearkey -t ed25519 -f "$DIR/host_keys/dropbear_ed25519_host_key" >/dev/null
  chmod 600 "$DIR/host_keys/dropbear_ed25519_host_key"
fi
if [ ! -f "$DIR/host_keys/dropbear_rsa_host_key" ]; then
  dropbearkey -t rsa -s 2048 -f "$DIR/host_keys/dropbear_rsa_host_key" >/dev/null
  chmod 600 "$DIR/host_keys/dropbear_rsa_host_key"
fi

# 5. Convenience shims in /usr/local/bin
for bin in rocm-smi amd-smi; do
  if [ -x "/opt/venv/bin/$bin" ] && [ ! -e "/usr/local/bin/$bin" ]; then
    ln -sf "/opt/venv/bin/$bin" "/usr/local/bin/$bin"
  fi
done
for bin in python pip; do
  if [ -x "/opt/venv/bin/$bin" ]; then
    printf "#!/bin/sh\nexec /opt/venv/bin/%s \"\$@\"\n" "$bin" > "/usr/local/bin/$bin"
    chmod +x "/usr/local/bin/$bin"
  fi
done

# 6. Write hardened FIFO Tornado WebSocket <-> TCP:2222 bridge
cat <<'PYEOF' > "$DIR/ws_ssh_bridge.py"
import collections
import hmac
import socket
import tornado.ioloop
import tornado.iostream
import tornado.locks
import tornado.tcpclient
import tornado.web
import tornado.websocket

TOKEN_PATH = "/workspace/.ssh-bridge/ws_token"
with open(TOKEN_PATH, "r", encoding="utf-8") as f:
    TOKEN = f.read().strip()


class HealthHandler(tornado.web.RequestHandler):
    def get(self):
        self.set_status(200)
        self.set_header("Content-Type", "text/plain; charset=utf-8")
        self.write("ok\n")


class SSHWSHandler(tornado.websocket.WebSocketHandler):
    def check_origin(self, origin):
        return True

    def open(self, token=""):
        self.closed = False
        self.stream = None
        self._tx_queue = collections.deque()
        self._tx_event = tornado.locks.Event()
        if not hmac.compare_digest(token or "", TOKEN):
            self.close(code=4403, reason="Forbidden")
            return
        self.set_nodelay(True)
        tornado.ioloop.IOLoop.current().spawn_callback(self._run_bridge)

    async def _run_bridge(self):
        try:
            client = tornado.tcpclient.TCPClient()
            stream = await client.connect("127.0.0.1", 2222)
            sock = stream.socket
            if sock is not None:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.closed:
                stream.close()
                return
            self.stream = stream
            tornado.ioloop.IOLoop.current().spawn_callback(self._ws_to_ssh_loop, stream)
            while not self.closed:
                try:
                    data = await stream.read_bytes(65536, partial=True)
                except tornado.iostream.StreamClosedError:
                    break
                if not data:
                    break
                if not self.closed:
                    await self.write_message(data, binary=True)
        except Exception:
            pass
        finally:
            self._cleanup()

    async def _ws_to_ssh_loop(self, stream):
        """Strict FIFO single-writer draining incoming WS frames into dropbear."""
        try:
            while not self.closed:
                while self._tx_queue and not self.closed:
                    chunk = self._tx_queue.popleft()
                    await stream.write(chunk)
                if self.closed:
                    break
                self._tx_event.clear()
                if not self._tx_queue:
                    await self._tx_event.wait()
        except Exception:
            pass
        finally:
            self._cleanup()

    def on_message(self, message):
        if self.closed:
            return
        data = message.encode("utf-8") if isinstance(message, str) else bytes(message)
        if data:
            self._tx_queue.append(data)
            self._tx_event.set()

    def on_close(self):
        self._cleanup()

    def _cleanup(self):
        if self.closed:
            return
        self.closed = True
        try:
            self._tx_event.set()
        except Exception:
            pass
        if self.stream is not None:
            try:
                self.stream.close()
            except Exception:
                pass
            self.stream = None
        try:
            if self.ws_connection is not None:
                self.close()
        except Exception:
            pass


def make_app():
    return tornado.web.Application(
        [(r"/", HealthHandler), (r"/healthz", HealthHandler), (r"/ws/([^/]+)", SSHWSHandler)],
        websocket_ping_interval=60,
        websocket_ping_timeout=60,
        websocket_max_message_size=16 * 1024 * 1024,
    )


if __name__ == "__main__":
    make_app().listen(18765, address="127.0.0.1")
    tornado.ioloop.IOLoop.current().start()
PYEOF
/opt/venv/bin/python3 -m py_compile "$DIR/ws_ssh_bridge.py"

# 7. Start dropbear (1 MB receive window -W 1048576) + ws_ssh_bridge.py
if [ ! -f /tmp/dropbear_amd.pid ] || ! kill -0 "$(cat /tmp/dropbear_amd.pid 2>/dev/null)" 2>/dev/null; then
  nohup dropbear -F -E -s -g -W 1048576 -p 127.0.0.1:2222 \
    -r "$DIR/host_keys/dropbear_ed25519_host_key" \
    -r "$DIR/host_keys/dropbear_rsa_host_key" \
    -P /tmp/dropbear_amd.pid > /tmp/dropbear_amd.log 2>&1 &
  sleep 1
fi

if [ ! -f /tmp/ws_ssh_bridge.pid ] || ! kill -0 "$(cat /tmp/ws_ssh_bridge.pid 2>/dev/null)" 2>/dev/null; then
  nohup /opt/venv/bin/python3 "$DIR/ws_ssh_bridge.py" > /tmp/ws_ssh_bridge.log 2>&1 &
  echo $! > /tmp/ws_ssh_bridge.pid
  sleep 1
fi

# 8. Expose local port 18765 via rc-tunnel
RC_BIN="${HOME:-/root}/.local/bin/rc-tunnel"
if [ ! -x "$RC_BIN" ]; then
  sh /var/run/secrets/frp-self-service/install
fi
if ! "$RC_BIN" status 2>/dev/null | grep -q "Status:.*active"; then
  "$RC_BIN" stop >/dev/null 2>&1 || true
  "$RC_BIN" expose -port 18765
fi

STATUS_OUT="$("$RC_BIN" status)"
echo "$STATUS_OUT"
URL="$(echo "$STATUS_OUT" | sed -n 's/^URL:[[:space:]]*//p')"
HOST="${URL#https://}"
WS_TOKEN="$(cat "$DIR/ws_token")"
printf "\nWSS_URL=wss://%s/ws/%s\n" "$HOST" "$WS_TOKEN"
printf "\n# ~/.ssh/config snippet:\nHost amd-gpu\n    HostName %s\n    User root\n    IdentityFile ~/.ssh/id_ed25519_github\n    IdentitiesOnly yes\n    ProxyCommand /opt/homebrew/bin/python3 ~/.ssh/amd_ws_proxy.py %%h /ws/%s\n    ServerAliveInterval 30\n    ServerAliveCountMax 3\n" "$HOST" "$WS_TOKEN"
