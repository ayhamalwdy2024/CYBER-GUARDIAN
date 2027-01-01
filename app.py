#!/usr/bin/env python3
"""Starts Cyber Guardian on this computer and opens it in the browser."""
import argparse
import json
import secrets
import socket
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from guardian import __version__, monitor, pdf
from guardian.errors import AppError
from guardian.scanner import PROFILES, Scanner, local_ip
from guardian.store import LANGUAGES, Store

ROOT = Path(__file__).resolve().parent
FILES = {"/": ("web/index.html", "text/html"), "/app.css": ("web/app.css", "text/css"),
         "/fonts/DejaVuSans.ttf": ("web/fonts/DejaVuSans.ttf", "font/ttf"),
         "/fonts/DejaVuSans-Bold.ttf": ("web/fonts/DejaVuSans-Bold.ttf", "font/ttf")}
FILES["/icon.png"] = ("web/icon.png", "image/png")
FILES.update({f"/{n}.js": (f"web/{n}.js", "text/javascript")
              for n in ("i18n", "demo", "report", "views", "app")})
FILES.update({f"/locales/{c}.json": (f"locales/{c}.json", "application/json") for c in LANGUAGES})
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "font-src 'self' data:; connect-src 'self'; frame-src 'self'; base-uri 'none'; "
       "form-action 'none'; frame-ancestors 'self'")


class Handler(BaseHTTPRequestHandler):
    store = scanner = token = hosts = None
    asked = 0  # when the open page last asked for something

    def log_message(self, *args):
        pass

    def reply(self, status, body, kind="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        text = kind.startswith("text/") or kind == "application/json"
        self.send_header("Content-Type", kind + ("; charset=utf-8" if text else ""))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(body)

    def allowed(self, api):
        """Blocks other websites: fixed host names, plus a secret token for the API."""
        if self.headers.get("Host") not in self.hosts:
            return False
        return not api or secrets.compare_digest(self.headers.get("X-Token") or "", self.token)

    def snapshot(self):
        me = {"name": socket.gethostname(), "ip": local_ip() or ""}
        with self.store.lock:
            return {**{k: v for k, v in self.store.data.items() if k != "known"},
                    "settings": self.store.settings, "scan": self.scanner.state,
                    "online": bool(me["ip"]), "self": {"name": me["name"], "ip": me["ip"]},
                    "checked": self.scanner.checked, "version": __version__,
                    "profiles": {k: len(v) for k, v in PROFILES.items()}}

    def handle_api(self, work):
        try:
            result = work()
            self.reply(200, *result) if isinstance(result, tuple) else self.reply(200, result)
        except AppError as error:
            self.reply(400, {"error": error.code, "params": error.params})
        except (ValueError, KeyError, TypeError):
            self.reply(400, {"error": "unknown", "params": {}})
        except OSError as error:
            print("error:", error, file=sys.stderr)
            self.reply(500, {"error": "unknown", "params": {}})

    def do_GET(self):
        path = self.path.split("?")[0]
        if not self.allowed(path.startswith("/api/")):
            return self.reply(403, {"error": "unknown", "params": {}})
        if path == "/api/state":
            Handler.asked = time.monotonic()
            return self.handle_api(self.snapshot)
        if path == "/api/traffic":
            return self.handle_api(lambda: {"counters": monitor.counters()})
        if path not in FILES:
            return self.reply(404, {"error": "unknown", "params": {}})
        name, kind = FILES[path]
        body = (ROOT / name).read_bytes()
        if path == "/":
            body = body.replace(b"%TOKEN%", self.token.encode()).replace(
                b"%LANG%", self.store.settings["language"].encode()).replace(
                b"%VERSION%", __version__.encode())
        self.reply(200, body, kind)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not self.allowed(True) or length > 8_000_000:
            return self.reply(403, {"error": "unknown", "params": {}})
        raw = self.rfile.read(length)
        self.handle_api(lambda: self.action(json.loads(raw or b"{}")))

    def action(self, body):
        path = self.path
        if path == "/api/pdf":
            return pdf.render(str(body["html"])), "application/pdf"
        if path == "/api/settings":
            self.store.update_settings(body)
        elif path == "/api/scan":
            self.scanner.start()
        elif path == "/api/stop":
            self.scanner.stop.set()
        elif path == "/api/known":
            self.scanner.set_known(str(body["ip"]), bool(body["known"]))
        elif path == "/api/read":
            with self.store.lock:
                for note in self.store.data["notes"]:
                    note["read"] = True
                self.store.save()
        elif path == "/api/clearnotes":
            with self.store.lock:
                self.store.data["notes"] = []
                self.store.save()
        elif path == "/api/clear":
            if self.scanner.state["running"]:
                raise AppError("running")
            self.store.clear()
        else:
            raise AppError("unknown")
        return self.snapshot()


def main():
    parser = argparse.ArgumentParser(description="Cyber Guardian")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    Handler.store = Store()
    Handler.scanner = Scanner(Handler.store)
    Handler.token = secrets.token_urlsafe(24)
    Handler.hosts = {f"127.0.0.1:{args.port}", f"localhost:{args.port}"}
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError:
        sys.exit(f"Port {args.port} is in use. Try: python3 app.py --port {args.port + 1}")
    threading.Thread(target=Handler.scanner.watch, daemon=True,
                     args=(lambda: time.monotonic() - Handler.asked < 90,)).start()
    url = f"http://127.0.0.1:{args.port}"
    print(f"Cyber Guardian {__version__}: {url}  (Ctrl+C to quit)", flush=True)
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
