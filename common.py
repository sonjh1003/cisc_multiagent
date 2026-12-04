"""실험 서비스에서 JSON 형식의 HTTP 요청과 응답을 처리하는 공통 코드."""

import json
import socket
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def post_json(url, payload, headers=None, timeout=10):
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.load(error)
        except (ValueError, UnicodeDecodeError):
            return error.code, {"error": error.read().decode("utf-8", "replace")}


class JsonHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def read_json(self):
        size = int(self.headers.get("Content-Length", "0"))
        if size > 65536:
            raise ValueError("request body exceeds 65536 bytes")
        return json.loads(self.rfile.read(size) or b"{}")

    def reply(self, status, payload):
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):
        return


class NoDelayThreadingHTTPServer(ThreadingHTTPServer):
    """Disable delayed TCP writes so response timing reflects policy work."""

    def get_request(self):
        request, address = super().get_request()
        request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return request, address


def serve(handler):
    NoDelayThreadingHTTPServer(("0.0.0.0", 8000), handler).serve_forever()
