"""Serve only the app's static assets on the local loopback interface."""

import argparse
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
ASSETS = {
    "/slow/": ("slow/index.html", "text/html"),
    "/slow/page/show.woff2": ("slow/page/show.woff2", "font/woff2"),
    "/slow/page/text.woff2": ("slow/page/text.woff2", "font/woff2"),
    "/assets/fonts/mono.ttf": ("assets/fonts/mono.ttf", "font/ttf"),
    "/demo.js": ("demo.js", "text/javascript"),
    "/worker.js": ("worker.js", "text/javascript"),
    "/": ("index.html", "text/html"),
    "/style.css": ("style.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
    "/core.js": ("core.js", "text/javascript"),
    "/container.js": ("container.js", "text/javascript"),
    "/tcp.js": ("tcp.js", "text/javascript"),
    "/captures/local-tcp.pcapng": (
        "captures/local-tcp.pcapng",
        "application/octet-stream",
    ),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        hosts = self.headers.get_all("Host", [])
        valid = len(hosts) == 1 and re.fullmatch(
            r"(?:localhost|127\.0\.0\.1)(?::[0-9]{1,5})?", hosts[0], re.I
        )
        asset = ASSETS.get(urlsplit(self.path).path) if valid else None
        status = 200 if asset else 404 if valid else 400
        body = (
            (ROOT / asset[0]).read_bytes()
            if asset
            else b"Not found"
            if valid
            else b"Use a loopback Host header"
        )
        self.send_response(status)
        media_type = asset[1] if asset else "text/plain"
        self.send_header(
            "Content-Type",
            media_type + ("; charset=utf-8" if media_type.startswith("text/") else ""),
        )
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            # The slow page is one self-contained file, so its own script, styles and fonts sit inside it.
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'"
            if asset and asset[0].startswith("slow/index")
            else "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'",
        )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_HEAD = do_GET


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Packet Porch: http://127.0.0.1:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
