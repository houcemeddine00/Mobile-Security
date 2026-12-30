"""Deliberately weak local HTTP server used to exercise the ZAP stage. Never expose it."""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    server_version = "WeakTest/1.0"

    def do_GET(self) -> None:
        body = b"<html><body><form action='/login' method='post'><input name='q'></form></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "session=sample-cookie-value; Path=/")
        self.send_header("X-Powered-By", "SampleFramework/1.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *_args: object) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
