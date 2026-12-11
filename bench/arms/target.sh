#!/usr/bin/env bash
# The target, for every arm: OWASP Juice Shop v20.5.0 in Docker, behind a
# reverse proxy that writes every request to a log.
#
# Why the proxy: "requests" and "never tested" have to be counted the same way
# for a tool that keeps its own request counter and for one that does not. The
# wire is the only place both are visible, so the target answers on :3000 through
# nginx and Juice Shop itself listens on :3001, and nginx logs the request line.
#
#   ./bench/arms/target.sh out/
#
# Writes out/target-mode.txt ("proxy" or "direct"), out/target.txt and
# out/target-access.log. If nginx cannot start, the container is moved to :3000
# and the mode says "direct": the run still happens, and its requests column
# says not counted rather than guessing.
set -euo pipefail

OUT=${1:-out}
IMAGE=${IMAGE:-bkimminich/juice-shop:v20.5.0}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

docker rm -f target >/dev/null 2>&1 || true
docker run -d --name target -p 3001:3000 "$IMAGE" >/dev/null
echo "target: waiting for $IMAGE on 3001"
ok=0
for i in $(seq 1 120); do
  if curl -fsS -m 2 -o /dev/null http://127.0.0.1:3001/; then ok=1; break; fi
  sleep 1
done
[ "$ok" = 1 ] || { docker logs target 2>&1 | tail -30; echo "target: did not answer in 120s" >&2; exit 1; }
docker ps --filter name=target >"$OUT/target.txt"
echo "target: up after ${i}s"

start_direct() {
  docker rm -f target >/dev/null 2>&1 || true
  docker run -d --name target -p 3000:3000 "$IMAGE" >/dev/null
  for i in $(seq 1 120); do
    if curl -fsS -m 2 -o /dev/null http://127.0.0.1:3000/; then break; fi
    sleep 1
  done
  echo direct >"$OUT/target-mode.txt"
  : >"$OUT/target-access.log"
  echo "target: no wire log, serving on 3000 directly"
}

command -v nginx >/dev/null 2>&1 || sudo apt-get install -y -qq nginx >/dev/null 2>&1 || true
if ! command -v nginx >/dev/null 2>&1; then
  start_direct
  exit 0
fi

CONF=$(mktemp)
cat >"$CONF" <<EOF
worker_processes 1;
error_log $OUT/nginx-error.log warn;
pid /tmp/nginx-arm.pid;
events { worker_connections 1024; }
http {
  client_body_temp_path /tmp/nginx-body;
  proxy_temp_path /tmp/nginx-proxy;
  fastcgi_temp_path /tmp/nginx-fastcgi;
  uwsgi_temp_path /tmp/nginx-uwsgi;
  scgi_temp_path /tmp/nginx-scgi;
  # access_log takes the NAME of a format declared by log_format. Both halves
  # are needed: naming a format that was never declared is also a startup error,
  # which is how this failed twice before it was caught.
  log_format wire '\$request_method \$request_uri';
  access_log $OUT/target-access.log wire;
  server {
    listen 3000;
    location / {
      proxy_pass http://127.0.0.1:3001;
      proxy_set_header Host \$host;
      proxy_set_header X-Forwarded-For \$remote_addr;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
    }
  }
}
EOF

# Created by the runner, before nginx runs: root creates the file on first write
# and a runner-owned file cannot be truncated afterwards without sudo, which is
# how a run once died with "target-access.log: Permission denied" after nginx had
# already started.
: >"$OUT/target-access.log"
chmod 666 "$OUT/target-access.log" 2>/dev/null || true

if sudo nginx -c "$CONF" 2>>"$OUT/nginx-error.log"; then
  ok=0
  for i in $(seq 1 30); do
    # The health probe uses / only: a truth-file URL probed here would look like
    # the arm testing that row, and the log is the evidence for "never tested".
    if curl -fsS -m 2 -o /dev/null http://127.0.0.1:3000/; then ok=1; break; fi
    sleep 1
  done
  if [ "$ok" = 1 ]; then
    echo proxy >"$OUT/target-mode.txt"
    echo "target: proxy on 3000 -> juice shop 3001, wire log at $OUT/target-access.log"
  else
    sudo nginx -s stop >/dev/null 2>&1 || true
    start_direct
  fi
else
  start_direct
fi
