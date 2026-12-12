#!/usr/bin/env python3
"""Local HTTPS download host and HTTP CRL for the revocation tests.

Binds the download names' intercepted address. The certificate it presents is
supplied by the test and is already revoked in the CRL served here.
"""

from __future__ import annotations

import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def main() -> None:
    config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    bodies = {path: Path(filename).read_bytes() for path, filename in config["bodies"].items()}
    crl_bytes = Path(config["crl"]).read_bytes()

    class DownloadHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            body = bodies.get(path)
            if body is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args) -> None:
            return

    class CrlHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/revoked.crl":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(crl_bytes)))
            self.send_header("Content-Type", "application/pkix-crl")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(crl_bytes)

        def log_message(self, fmt: str, *args) -> None:
            return

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(config["cert"], config["key"])
    https = ThreadingHTTPServer(("127.0.0.1", 443), DownloadHandler)
    https.socket = context.wrap_socket(https.socket, server_side=True)
    crl = ThreadingHTTPServer(("127.0.0.1", int(config["crl_port"])), CrlHandler)

    import threading

    threading.Thread(target=crl.serve_forever, daemon=True).start()
    threading.Thread(target=https.serve_forever, daemon=True).start()
    Path(config["ready"]).write_text(str(os_getpid()), encoding="utf-8")
    print("READY", flush=True)
    threading.Event().wait()


def os_getpid() -> int:
    import os

    return os.getpid()


if __name__ == "__main__":
    main()
