"""Local API for the tests: `secure` behaves well, `weak` has one deliberate fault per area. Never expose it."""
import base64
import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

USERS = {"amal@example.org": "Right-Pass-1", "sami@example.org": "Right-Pass-2"}
KEY = b"only-for-tests"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def sign(text: str) -> str:
    return b64(hmac.new(KEY, text.encode(), hashlib.sha256).digest())


class Api(BaseHTTPRequestHandler):
    weak = False
    revoked: set = set()
    failures: dict = {}
    protocol_version = "HTTP/1.1"

    def version_string(self) -> str:
        return "WeakTest/1.0" if self.weak else "api"

    def reply(self, status: int, body: object, kind: str = "application/json") -> None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        if self.weak:
            self.send_header("X-Powered-By", "SampleFramework/1.0")
            if self.headers.get("Origin"):
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Access-Control-Allow-Credentials", "true")
        else:
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def crash(self) -> None:
        self.reply(500, "Traceback (most recent call last):\n  sqlite3.OperationalError", "text/plain")

    def user(self) -> str | None:
        token = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
        parts = token.split(".")
        if len(parts) != 3 or (token in self.revoked and not self.weak):
            return None
        try:
            claims = json.loads(unb64(parts[1]))
        except ValueError:
            return None
        valid = hmac.compare_digest(sign(f"{parts[0]}.{parts[1]}"), parts[2])
        return claims.get("sub") if valid or self.weak else None  # weak: the signature is ignored

    def login(self, raw: bytes) -> None:
        if not self.weak and (len(raw) > 100_000 or "json" not in self.headers.get("Content-Type", "")):
            return self.reply(413 if len(raw) > 100_000 else 415, {"error": "refused"})
        try:
            body = json.loads(raw)
            email, password = body["email"], body["password"]
            if not self.weak and not (isinstance(email, str) and isinstance(password, str) and 0 < len(email) < 200):
                raise ValueError
            if self.weak and "' OR" in str(email):
                email, password = "amal@example.org", USERS["amal@example.org"]
            known = USERS.get(email)
        except (ValueError, KeyError, TypeError, RecursionError):
            return self.crash() if self.weak else self.reply(400, {"error": "Invalid request"})
        if known is None or known != password:
            self.failures[email] = self.failures.get(email, 0) + 1
            if not self.weak and self.failures[email] > 5:
                return self.reply(429, {"error": "Too many attempts"})
            return self.reply(404 if self.weak and known is None else 401, {"error": "Invalid credentials"})
        claims = {"sub": email, "iat": int(time.time()), "jti": os.urandom(8).hex()}
        if not self.weak:
            claims["exp"] = claims["iat"] + 3600
        text = b64(b'{"alg":"HS256","typ":"JWT"}') + "." + b64(json.dumps(claims).encode())
        return self.reply(200, {"data": {"token": f"{text}.{sign(text)}", **({"password": password} if self.weak else {})}})

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        user = self.user()
        if url.path == "/":
            return self.reply(200, {"status": "ok"})
        if url.path == "/.env" and self.weak:
            return self.reply(200, "DB_PASSWORD=sample\n", "text/plain")
        if url.path == "/products":
            if self.weak:
                if not query.get("page", "1").isdigit():
                    return self.crash()
                return self.reply(200, f"<p>{query.get('q', '')}</p>", "text/html")
            return self.reply(200 if query.get("page", "1").isdigit() else 400, {"items": [1, 2]})
        if url.path.startswith("/orders/"):
            if user is None:
                return self.reply(401, {"error": "Login needed"})
            if url.path != "/orders/7":
                return self.reply(404, {"error": "Not found"})
            if user != "amal@example.org" and not self.weak:
                return self.reply(404, {"error": "Not found"})
            return self.reply(200, {"id": 7, **({"passwordHash": "x"} if self.weak else {})})
        if url.path == "/admin/users":
            return self.reply(200 if self.weak and user else 403 if user else 401, {})
        return self.reply(404, {"error": "Not found"})

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/auth/login":
            return self.login(raw)
        if self.path == "/auth/logout" and self.user():
            self.revoked.add(self.headers["Authorization"].removeprefix("Bearer "))
            return self.reply(200, {})
        if self.path == "/notes":
            return self.reply(201 if self.user() else 401, {})
        return self.reply(404, {"error": "Not found"})

    def do_TRACE(self) -> None:
        self.reply(200 if self.weak else 405, {})

    def log_message(self, *_args: object) -> None:
        pass


def server(port: int, weak: bool) -> ThreadingHTTPServer:
    handler = type("Handler", (Api,), {"weak": weak, "revoked": set(), "failures": {}})
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


PROFILE = {
    "login": {"method": "POST", "path": "/auth/login", "form": False, "token_path": "data.token",
              "body": {"email": "${MST_TEST_USERNAME}", "password": "${MST_TEST_PASSWORD}"}},
    "logout": {"method": "POST", "path": "/auth/logout"}, "auth_header": "Authorization: Bearer {token}",
    "endpoints": [
        {"method": "GET", "path": "/products", "auth": False, "query": {"page": "1", "limit": "10", "q": "tea"}},
        {"method": "GET", "path": "/orders/{id}", "auth": True, "owned": True, "path_params": {"id": 7}},
        {"method": "GET", "path": "/admin/users", "auth": True, "admin": True},
        {"method": "POST", "path": "/notes", "auth": True, "disposable": True, "body": {"text": "x"}}]}
CREDENTIALS = {"MST_TEST_USERNAME": "amal@example.org", "MST_TEST_PASSWORD": USERS["amal@example.org"],
               "MST_TEST2_USERNAME": "sami@example.org", "MST_TEST2_PASSWORD": USERS["sami@example.org"]}

if __name__ == "__main__":
    server(int(sys.argv[1]), sys.argv[2:] == ["weak"]).serve_forever()
