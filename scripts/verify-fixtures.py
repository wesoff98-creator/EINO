#!/usr/bin/env python3
"""A fixture host for the verification step.

It answers the same way every time, so a classification is reproducible. The
cases are chosen to be hard: a page that still answers 200 but lost its marker,
a hit that only exists behind a cookie, a redirect to a login page, a version
outside the range, a product with no version at all.

usage: scripts/verify-fixtures.py --port-file /tmp/fx.port [--bind 172.20.10.132]

--bind matters: the guard refuses loopback as an engagement target, so a fixture
run has to be served on a scoped, non-loopback address. Binding 127.0.0.1 while
the findings name a scoped address gives "connection refused" on every replay,
which looks like a classifier failure and is only a socket that never listened.
"""
import argparse, http.server, json, socketserver, threading

MARKER = "EINO-MARKER"


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body="", extra=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/real/marker":
            return self.send(200, "<html>Index of /admin %s</html>" % MARKER)
        if p == "/real/plain":
            return self.send(200, "<html>welcome to the status page</html>")
        if p == "/false/marker-gone":
            # The page still answers, but the thing the scanner matched is not
            # on it any more.
            return self.send(200, "<html>Index of /admin</html>")
        if p == "/false/404":
            return self.send(404, "not found")
        if p == "/false/500":
            return self.send(500, "boom %s" % MARKER)
        if p == "/false/empty":
            return self.send(200, "")
        if p == "/false/redirect-login":
            return self.send(302, "", {"Location": "/login"})
        if p == "/login":
            return self.send(200, "<html>sign in</html>")
        if p == "/false/cookie":
            # The hit only exists for a browser that already holds a session.
            # The verifier sends no cookies, so it must not be counted.
            if "session=" in (self.headers.get("Cookie") or ""):
                return self.send(200, "<html>%s</html>" % MARKER)
            return self.send(403, "forbidden")
        return self.send(404, "not found")

    def do_POST(self):
        # Any write is a bug: the fixture says so loudly.
        self.send(405, "verification must never write to a host")


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port-file", required=True)
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--bind", default="127.0.0.1",
                    help="address to listen on; use the scoped non-loopback address for a guard-approved run")
    a = ap.parse_args()
    srv = Server((a.bind, a.port), Handler)
    with open(a.port_file, "w") as fh:
        fh.write(str(srv.server_address[1]))
    srv.serve_forever()


if __name__ == "__main__":
    main()
