"""Локальный учебный API. Работает только на loopback и не требует ключа."""
import json
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread


@contextmanager
def demo_server(path):
    with open(path, encoding="utf-8") as file:
        reports = json.load(file)
    if not isinstance(reports, dict):
        raise ValueError("Ожидался словарь ответов")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            ip = self.path.rsplit("/", 1)[-1]
            if ip not in reports:
                self.send_error(404)
                return
            body = json.dumps(reports[ip]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/api/v3/ip_addresses/"
        finally:
            server.shutdown()
            thread.join()
