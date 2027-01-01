#!/usr/bin/env python3
"""Run the happy, negative and edge test cases against the backend, through ZAP.

    init   write zap/api-profile.yaml from the recorded traffic and the project plan; review it before the run
    run    run the cases (needs --approve-tests)

ZAP keeps every request and response. Each request carries the header X-MST-Case with its case ID.
Credentials come from MST_TEST_USERNAME / MST_TEST_PASSWORD, and MST_TEST2_* for the second account.
On production only the cases marked `production: true` run.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import socket
import ssl
import sys
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, urlsplit

from msec_common import (
    CONFIRMED, EXIT_OK, FAIL, LOCAL_HOSTS, NOT_TESTED, PASS, POTENTIAL, WARNING, Assessment, Finding, StageBlocked,
    StageError, StageResult, emit, finish_blocked, load_config, log, read_json, redact, setup_logging,
)

stage_cases = import_module("stage-cases")
STAGE, TOOL = "zap-tests", "OWASP ZAP (test cases)"
CHECKS = {"02-server": "NET-SERVER", "05-zap-happy-path": "NET-HAPPY", "06-zap-negative-path": "NET-NEGATIVE",
          "07-zap-edge-cases": "NET-EDGE"}
DENIED = (401, 403)
INTERNALS = re.compile(r"Traceback \(most recent|\bat [\w$.]+\([\w$]+\.(?:java|kt|js|ts):\d+|node_modules[/\\]|SQLSTATE|"
                       r"SQL syntax|ORA-\d{5}|SqlException|SequelizeDatabaseError|PG::|psycopg|sqlite3?\.\w*Error|"
                       r"Unhandled exception|Stack trace:|[A-Z]:\\\\?Users\\", re.I)
SECRET_KEY = re.compile(r"^(?:password|passwd|pwd|password_?hash|hashed_?password|salt|client_?secret|private_?key|cvv|otp)$", re.I)
NEVER = re.compile(r"(?i)delete|remove|destroy|deactivate|cancel|purge|reset|payment|checkout|purchase|transfer|refund|sms|otp|invite")
LOGIN_PATH = re.compile(r"(?i)/(log-?in|sign-?in|authenticate|token|session)s?/?$")
LOGOUT_PATH = re.compile(r"(?i)/(log-?out|sign-?out)/?$")


@dataclass
class Reply:
    method: str
    path: str
    status: int
    headers: Any
    text: str
    size: int
    seconds: float
    cookies: list[str]

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def json(self) -> Any:
        try:
            return json.loads(self.text)
        except ValueError:
            return None

    def __str__(self) -> str:
        return f"{self.method} {self.path[:120]} -> {self.status}"


class Skip(Exception):
    """The case does not apply or lacks data: reported as NOT TESTED."""


Outcome = tuple[str, str]


def expand(value: Any) -> Any:
    """Replace ${MST_...} with the environment variable; no other variable can be read."""
    if isinstance(value, str):
        def lookup(match: re.Match[str]) -> str:
            found = os.environ.get(match[1])
            if not found:
                raise Skip(f"{match[1]} is not set")
            return found
        return re.sub(r"\$\{(MST_\w+)\}", lookup, value)
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    return [expand(v) for v in value] if isinstance(value, list) else value


def dig(data: Any, path: str) -> Any:
    for part in path.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    return data


def b64json(part: str) -> Any:
    try:
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except ValueError:
        return None


def keys_of(data: Any) -> set[str]:
    if isinstance(data, dict):
        return set(data) | {k for v in data.values() for k in keys_of(v)}
    return {k for v in data for k in keys_of(v)} if isinstance(data, list) else set()


def tls_adapter(context: ssl.SSLContext) -> Any:
    """A requests adapter that uses this TLS context, also through a proxy."""
    from requests.adapters import HTTPAdapter

    class Adapter(HTTPAdapter):
        def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
            super().init_poolmanager(*args, ssl_context=context, **kwargs)

        def proxy_manager_for(self, proxy: str, **kwargs: Any) -> Any:
            return super().proxy_manager_for(proxy, ssl_context=context, **kwargs)

        def build_connection_pool_key_attributes(self, request: Any, verify: Any, cert: Any = None) -> Any:
            host, pool = super().build_connection_pool_key_attributes(request, verify, cert)
            pool.pop("ca_certs", None)  # the context already holds the only certificate to trust
            return host, pool

        def cert_verify(self, connection: Any, url: str, verify: Any, cert: Any) -> None:
            connection.cert_reqs = "CERT_REQUIRED"

    return Adapter()


class Api:
    """Sends requests through ZAP and remembers them as evidence."""

    def __init__(self, profile: dict[str, Any], proxy: str | None, ca: Path | None = None, delay: float = 0.05) -> None:
        import requests

        self.tls = ssl.create_default_context(cafile=str(ca) if ca else None)
        # The ZAP root certificate has no Authority Key Identifier, which only the strict flag of Python 3.13+ demands.
        self.tls.verify_flags &= ~ssl.VERIFY_X509_STRICT

        self.requests, self.profile, self.proxy, self.delay = requests, profile, proxy, delay
        self.base = profile["base_url"].rstrip("/")
        self.host = urlsplit(self.base)
        self.case, self.sent = "", []
        self._login: Reply | None = None
        self._answers: dict[int, bool] = {}
        self.endpoints = profile.get("endpoints") or []

    # ---- transport
    def send(self, method: str, path: str, *, token: str | None = None, headers: dict[str, str] | None = None,
             **kwargs: Any) -> Reply:
        request_headers = {"X-MST-Case": self.case, **(headers or {})}
        if token:
            name, _, form = (self.profile.get("auth_header") or "Authorization: Bearer {token}").partition(":")
            request_headers[name.strip()] = form.strip().replace("{token}", token)
        session = self.requests.Session()
        session.trust_env = False
        session.mount("https://", tls_adapter(self.tls))  # trusts ZAP, which re-signs TLS; SV-02 checks the real certificate
        # The URL is set after preparing it, so that path variants reach the server unchanged.
        prepared = session.prepare_request(self.requests.Request(method, self.base + path, headers=request_headers, **kwargs))
        if "params" not in kwargs:
            prepared.url = self.base + path
        target = urlsplit(prepared.url)
        # A path such as ".example.com/x" or "@example.com/x" would change the host.
        if not path.startswith("/") or (target.scheme, target.hostname, target.port) != (self.host.scheme, self.host.hostname, self.host.port):
            session.close()
            raise StageError(f"{path[:80]} leaves the approved server {self.base}; nothing was sent")
        started = time.monotonic()
        try:
            response = session.send(prepared, proxies={"http": self.proxy, "https": self.proxy} if self.proxy else {},
                                    timeout=30, allow_redirects=False)
        except self.requests.RequestException as exc:
            raise StageError(f"{method} {path[:80]}: no response ({type(exc).__name__})") from exc
        finally:
            session.close()
        if response.status_code in (502, 504) and "ZAP Error" in response.text[:500]:
            raise StageError(f"{method} {path[:80]}: ZAP could not reach the server")
        cookies = response.raw.headers.getlist("Set-Cookie") if hasattr(response.raw.headers, "getlist") else []
        reply = Reply(method, path, response.status_code, response.headers, response.text, len(response.content),
                      time.monotonic() - started, cookies)
        self.sent.append(reply)
        time.sleep(self.delay)
        return reply

    # ---- profile
    def path(self, endpoint: dict[str, Any], **override: Any) -> str:
        values = {**(endpoint.get("path_params") or {}), **override}

        def fill(match: re.Match[str]) -> str:
            if match[1] not in values:
                raise Skip(f"The profile has no value for {match[0]} in {endpoint['path']}")
            return str(expand(values[match[1]]))
        return re.sub(r"\{(\w+)\}", fill, endpoint["path"])

    def reads(self, auth: bool | None = None, admin: bool = False) -> list[dict[str, Any]]:
        found = [e for e in self.endpoints if e.get("method", "GET").upper() == "GET" and bool(e.get("admin")) == admin
                 and isinstance(e.get("auth"), bool) and (auth is None or e.get("auth") is auth) and not NEVER.search(e["path"])]
        usable = [e for e in found if set(re.findall(r"\{(\w+)\}", e["path"])) <= set(e.get("path_params") or {})]
        if not usable:
            kind = "admin" if admin else "private" if auth else "public" if auth is False else "readable"
            raise Skip(f"The API profile lists no usable {kind} GET endpoint")
        return usable[:10]

    def answering(self, auth: bool | None = None) -> list[dict[str, Any]]:
        """Reads that answer a normal request with 2xx.

        Elsewhere a refusal or a harmless answer proves nothing: a wrong path or a wrong auth_header looks the same.
        """
        found, why = [], ""
        for endpoint in self.reads(auth):
            if id(endpoint) not in self._answers:
                try:
                    self._answers[id(endpoint)] = self.get_as(endpoint).ok
                except Skip as exc:
                    why = f" ({exc})"
                    continue
            if self._answers[id(endpoint)]:
                found.append(endpoint)
        if not found:
            raise Skip(f"No listed GET endpoint answers a normal request with 2xx{why}; check the profile and the test account")
        return found

    def get(self, endpoint: dict[str, Any], token: str | None = None, query: dict[str, Any] | None = None, **kw: Any) -> Reply:
        return self.send("GET", self.path(endpoint), token=token, params={**(endpoint.get("query") or {}), **(query or {})}, **kw)

    def get_as(self, endpoint: dict[str, Any], query: dict[str, Any] | None = None, **kw: Any) -> Reply:
        """GET with a session where the endpoint needs one."""
        return self.get(endpoint, self.token() if endpoint.get("auth") else None, query, **kw)

    # ---- login
    @property
    def login_spec(self) -> dict[str, Any]:
        spec = self.profile.get("login")
        if not spec or not spec.get("path"):
            raise Skip("The API profile has no login request")
        return spec

    def fields(self) -> tuple[str, str]:
        """Names of the user and password fields of the login body."""
        body = self.login_spec.get("body") or {}
        password = next((k for k, v in body.items() if "PASSWORD" in str(v)), None)
        user = next((k for k, v in body.items() if "USERNAME" in str(v)), None)
        if not user or not password:
            raise Skip("The login body of the profile needs ${MST_TEST_USERNAME} and ${MST_TEST_PASSWORD}")
        return user, password

    def post_login(self, body: Any = None, second: bool = False, **kwargs: Any) -> Reply:
        spec = self.login_spec
        if body is None and not {"data"} & set(kwargs):
            template = json.dumps(spec["body"])
            body = expand(json.loads(template.replace("MST_TEST_", "MST_TEST2_") if second else template))
        if body is not None:
            kwargs["data" if spec.get("form") else "json"] = body
        return self.send(spec.get("method", "POST"), spec["path"], **kwargs)

    def fake(self, **changes: Any) -> dict[str, Any]:
        """A login body for a user that does not exist, so that no real account can be locked."""
        user, password = self.fields()
        body = {k: v for k, v in self.login_spec["body"].items() if k not in (user, password)}
        return {**expand(body), user: f"mst-{secrets.token_hex(4)}@example.invalid", password: "Wrong-" + secrets.token_hex(4),
                **{{"user": user, "password": password}[k]: v for k, v in changes.items()}}

    def session_of(self, reply: Reply) -> str | None:
        if not reply.ok:
            return None
        path = self.login_spec.get("token_path")
        if path:
            value = dig(reply.json(), path)
            return str(value) if value else None
        return "; ".join(c.split(";")[0] for c in reply.cookies) or None

    def login(self) -> Reply:
        if self._login is None:
            self._login = self.post_login()
        return self._login

    def token(self) -> str:
        value = self.session_of(self.login())
        if not value:
            raise Skip(f"No session: the login with the test account answered {self.login().status}")
        return value

    def jwt(self) -> tuple[dict[str, Any], dict[str, Any], str]:
        token = self.token()
        parts = token.split(".")
        header, claims = (b64json(parts[0]), b64json(parts[1])) if len(parts) == 3 else (None, None)
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise Skip("The session is not a JWT")
        return header, claims, token

    def logout(self, token: str) -> Reply:
        spec = self.profile.get("logout")
        if not spec or not spec.get("path"):
            raise Skip("The API profile has no logout request")
        return self.send(spec.get("method", "POST"), spec["path"], token=token)


# --------------------------------------------------------------------------- verdict helpers
def verdict(bad: list[Any], good: str, problem: str) -> Outcome:
    return (FAIL, f"{problem}: " + "; ".join(map(str, bad[:5]))) if bad else (PASS, good)


def refused(replies: list[Reply], api: Api | None = None) -> Outcome:
    """Login variants must end in 4xx: no session, no server error, no internals."""
    for reply in replies:
        if api and api.session_of(reply):
            return FAIL, f"A session was given: {reply}"
    broken = [r for r in replies if r.status >= 500 or INTERNALS.search(r.text)]
    if broken:
        return verdict(broken, "", "Server error or internal details")
    odd = [r for r in replies if not 400 <= r.status < 500]
    if odd:
        return WARNING, "No session was given, but the answer is not 4xx: " + "; ".join(map(str, odd[:5]))
    return PASS, "Refused without server error"


def no_error(replies: list[Reply]) -> Outcome:
    return verdict([r for r in replies if r.status >= 500 or INTERNALS.search(r.text)], "No server error",
                   "Server error or internal details")


def denied(replies: list[Reply], expected: tuple[int, ...] = DENIED) -> Outcome:
    """Access control: a 2xx is a failure, an expected status a pass, anything else needs a look."""
    opened = [r for r in replies if r.ok]
    if opened:
        return verdict(opened, "", "Access was given")
    odd = [r for r in replies if r.status not in expected]
    if odd:
        return WARNING, "No access, but an unexpected status: " + "; ".join(map(str, odd[:5]))
    return PASS, f"Access refused on {len(replies)} request(s)"


def over_https(api: Api) -> None:
    if api.host.scheme != "https":
        raise Skip("A local backend without TLS was tested" if api.host.hostname in LOCAL_HOSTS else "The backend does not use HTTPS")


def trusting() -> ssl.SSLContext:
    """Full validation with the certificates of the system and of certifi: Python on macOS can come without any."""
    import certifi

    context = ssl.create_default_context()
    context.load_verify_locations(certifi.where())
    return context


def tls(api: Api, context: ssl.SSLContext) -> ssl.SSLSocket:
    raw = socket.create_connection((api.host.hostname, api.host.port or 443), timeout=15)
    try:
        return context.wrap_socket(raw, server_hostname=api.host.hostname)
    except BaseException:
        raw.close()
        raise


def unverified() -> ssl.SSLContext:
    """TLS 1.2 or newer without certificate validation, which SV-02 covers."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def with_params(api: Api, value: str, numeric: bool = False) -> list[Reply]:
    """Send `value` in every query parameter of the read endpoints, one at a time."""
    replies = []
    for endpoint in api.answering():
        for name, old in (endpoint.get("query") or {}).items():
            if not numeric or re.fullmatch(r"-?\d+", str(old)):
                replies.append(api.get_as(endpoint, {name: value}))
    if not replies:
        raise Skip(f"No GET endpoint of the profile has a {'numeric ' if numeric else ''}query parameter")
    return replies[:20]


# --------------------------------------------------------------------------- test cases
TESTS: dict[str, Callable[[Api], Outcome]] = {}


def test(function: Callable[[Api], Outcome]) -> Callable[[Api], Outcome]:
    TESTS[function.__name__.removeprefix("t_")] = function
    return function


# ---- server
@test
def t_server_answers(api: Api) -> Outcome:
    reply = api.send("GET", "/")
    return (WARNING if reply.status >= 500 else PASS), f"The server answers with {reply.status}"


@test
def t_certificate_valid(api: Api) -> Outcome:
    over_https(api)
    try:
        with tls(api, trusting()) as sock:
            return PASS, f"Validated certificate, {sock.version()}"
    except ssl.SSLCertVerificationError as exc:
        return FAIL, f"Certificate rejected: {exc.verify_message}"


@test
def t_certificate_lifetime(api: Api) -> Outcome:
    over_https(api)
    try:
        with tls(api, trusting()) as sock:
            end = ssl.cert_time_to_seconds(sock.getpeercert()["notAfter"])
    except ssl.SSLCertVerificationError as exc:
        raise Skip(f"The certificate is not valid: {exc.verify_message}") from exc
    days = int((end - time.time()) / 86400)
    return (PASS if days >= 30 else FAIL), f"The certificate is valid for {days} more days"


@test
def t_old_tls_refused(api: Api) -> Outcome:
    over_https(api)
    tls(api, unverified()).close()  # a server that refuses every connection would otherwise look strict
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        try:
            context.set_ciphers("ALL:@SECLEVEL=0")
            context.minimum_version, context.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
        except (ssl.SSLError, ValueError) as exc:
            raise Skip("The TLS library of this laptop cannot offer TLS 1.0 and 1.1") from exc
    try:
        with tls(api, context) as sock:
            return FAIL, f"The server accepted {sock.version()}"
    except ssl.SSLError as exc:
        if exc.reason in ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"):
            raise Skip("The TLS library of this laptop cannot offer TLS 1.0 and 1.1") from exc
        return PASS, f"The server refused the handshake ({exc.reason})"
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return PASS, "The server closed the connection"


@test
def t_modern_tls(api: Api) -> Outcome:
    over_https(api)
    try:
        with tls(api, unverified()) as sock:
            return PASS, f"Negotiated {sock.version()}"
    except ssl.SSLError as exc:
        return FAIL, f"No TLS 1.2 or newer: {exc.reason}"


@test
def t_http_redirects(api: Api) -> Outcome:
    over_https(api)
    try:
        socket.create_connection((api.host.hostname, 80), timeout=10).close()
    except (ConnectionRefusedError, TimeoutError):
        return PASS, "Port 80 does not answer"
    session = api.requests.Session()
    session.trust_env = False  # not through a proxy of this laptop
    try:
        reply = session.get(f"http://{api.host.hostname}/", timeout=10, allow_redirects=False, headers={"X-MST-Case": api.case})
    except api.requests.RequestException as exc:
        raise StageError(f"Port 80 is open but gave no HTTP answer ({type(exc).__name__})") from exc
    finally:
        session.close()
    target = reply.headers.get("Location", "")
    safe = 300 <= reply.status_code < 400 and target.startswith("https://")
    return (PASS if safe else FAIL), f"HTTP answers {reply.status_code} {safe_location(target)}".strip()


def safe_location(url: str) -> str:
    return url.split("?")[0][:120]


@test
def t_error_page_clean(api: Api) -> Outcome:
    reply = api.send("GET", f"/mst-{secrets.token_hex(6)}")
    return verdict([reply] if INTERNALS.search(reply.text) else [], "No internal details in the error page", "Internal details")


def exposed(api: Api, paths: list[str], pattern: str, problem: str) -> Outcome:
    replies = [api.send("GET", p) for p in paths]
    return verdict([r for r in replies if r.ok and re.search(pattern, r.text, re.I | re.M)], "Not available", problem)


@test
def t_env_hidden(api: Api) -> Outcome:
    return exposed(api, ["/.env", "/.env.local", "/.env.production"], r"^[A-Z][A-Z0-9_]+\s*=", "Readable")


@test
def t_git_hidden(api: Api) -> Outcome:
    return exposed(api, ["/.git/HEAD", "/.git/config"], r"^ref: refs/|^\[core\]", "Readable")


@test
def t_docs_hidden(api: Api) -> Outcome:
    return exposed(api, ["/swagger", "/swagger/index.html", "/swagger-ui/index.html", "/swagger.json", "/api-docs", "/v3/api-docs",
                         "/openapi.json", "/docs"], r"swagger|\"openapi\"|redoc", "Public documentation")


@test
def t_management_hidden(api: Api) -> Outcome:
    return exposed(api, ["/actuator", "/actuator/env", "/metrics", "/debug/vars", "/server-status", "/phpinfo.php"],
                   r"\"_links\"|propertySources|^# HELP|memstats|Apache Server Status|phpinfo\(\)", "Public management endpoint")


@test
def t_no_listing(api: Api) -> Outcome:
    return exposed(api, ["/uploads/", "/static/", "/public/", "/files/", "/images/", "/backup/"],
                   r"<title>(Index of|Directory listing)", "Directory listing")


# ---- happy path
@test
def t_login_ok(api: Api) -> Outcome:
    reply = api.login()
    if api.session_of(reply):
        return PASS, "The test account received a session"
    return (WARNING if reply.ok else FAIL), f"No session was found in the answer ({reply.status}); check the account and token_path"


@test
def t_login_https(api: Api) -> Outcome:
    _ = api.login_spec
    if api.host.scheme == "https":
        return PASS, f"The login uses {api.base}"
    if api.host.hostname in LOCAL_HOSTS:
        raise Skip("The backend runs on this laptop without TLS; check the deployed server")
    return FAIL, f"The login uses {api.base}"


@test
def t_private_reads(api: Api) -> Outcome:
    replies = [api.get_as(e) for e in api.reads(True)]
    return verdict([r for r in replies if not r.ok], f"{len(replies)} endpoint(s) answered 2xx", "Not 2xx")


@test
def t_public_reads(api: Api) -> Outcome:
    replies = [api.get(e) for e in api.reads(False)]
    return verdict([r for r in replies if not r.ok], f"{len(replies)} endpoint(s) answered 2xx", "Not 2xx")


@test
def t_write_ok(api: Api) -> Outcome:
    writes = [e for e in api.endpoints if e.get("disposable") is True and e.get("method", "").upper() in ("POST", "PUT", "PATCH")
              and not NEVER.search(e["path"])]
    if not writes:
        raise Skip("No write of the API profile is marked disposable: true")
    replies = [api.send(e["method"].upper(), api.path(e), json=expand(e.get("body") or {}),
                        token=api.token() if e.get("auth") else None) for e in writes[:5]]
    return verdict([r for r in replies if not r.ok], f"{len(replies)} write(s) answered 2xx", "Not 2xx")


@test
def t_json_type(api: Api) -> Outcome:
    replies = [r for r in (api.get_as(e) for e in api.answering()) if isinstance(r.json(), (dict, list))]
    if not replies:
        raise Skip("No endpoint returned JSON")
    return verdict([r for r in replies if "json" not in r.headers.get("Content-Type", "").lower()],
                   f"{len(replies)} JSON response(s) have the right type", "Wrong Content-Type")


@test
def t_repeatable(api: Api) -> Outcome:
    pairs = [(api.get_as(e), api.get_as(e)) for e in api.answering()]
    return verdict([f"{a} then {b.status}" for a, b in pairs if a.status != b.status], "Equal status", "Different status")


@test
def t_fast(api: Api) -> Outcome:
    replies = [api.get_as(e) for e in api.answering()]
    slow = [f"{r} in {r.seconds:.1f} s" for r in replies if r.seconds > 3]
    return verdict(slow, f"Slowest: {max(r.seconds for r in replies):.2f} s", "Slow")


@test
def t_password_not_echoed(api: Api) -> Outcome:
    password = os.environ.get("MST_TEST_PASSWORD")
    if not password or not api.login().ok:
        raise Skip("No successful login with the test account")
    return verdict([api.login()] if password in api.login().text else [], "Password absent", "Password returned")


@test
def t_no_secret_fields(api: Api) -> Outcome:
    replies = [r for r in (api.get_as(e) for e in api.answering()) if isinstance(r.json(), (dict, list))]
    if not replies:
        raise Skip("No endpoint returned JSON")
    bad = [f"{r} has {', '.join(hits)}" for r in replies
           if (hits := sorted(k for k in keys_of(r.json()) if SECRET_KEY.match(k)))]
    return verdict(bad, "No secret field name", "Secret field")


@test
def t_token_expires(api: Api) -> Outcome:
    claims = api.jwt()[1]
    if not isinstance(claims.get("exp"), (int, float)):
        return FAIL, "The JWT has no exp claim"
    hours = (claims["exp"] - claims.get("iat", time.time())) / 3600
    return (PASS if hours <= 24.1 else FAIL), f"The JWT is valid for {hours:.1f} hours"


@test
def t_token_signed(api: Api) -> Outcome:
    alg = str(api.jwt()[0].get("alg"))
    return (FAIL if alg.lower() == "none" else PASS), f"alg={alg}"


@test
def t_token_claims(api: Api) -> Outcome:
    return verdict([k for k in keys_of(api.jwt()[1]) if SECRET_KEY.match(k)], "No secret claim", "Secret claim")


@test
def t_new_session(api: Api) -> Outcome:
    first, second = api.token(), api.session_of(api.post_login())
    if not second:
        raise Skip("The second login gave no session")
    if first != second:
        return PASS, "Two logins gave different sessions"
    # A JWT made twice in the same second can be identical without being reused.
    time.sleep(1.5)
    third = api.session_of(api.post_login())
    return (FAIL, "Logins return the same session") if first == third else (PASS, "A later login gave a new session")


@test
def t_not_cached(api: Api) -> Outcome:
    replies = [api.get_as(e) for e in api.answering(True)]
    return verdict([r for r in replies if not re.search("no-store|no-cache|private", r.headers.get("Cache-Control", ""))],
                   "Caching is limited", "Cacheable")


@test
def t_cookie_flags(api: Api) -> Outcome:
    cookies = api.login().cookies
    if not cookies:
        raise Skip("The login sets no cookie")
    weak = [c.split("=")[0] for c in cookies if "httponly" not in c.lower() or "secure" not in c.lower()]
    return verdict(weak, "HttpOnly and Secure are set", "Missing HttpOnly or Secure")


@test
def t_no_banner(api: Api) -> Outcome:
    reply = api.get_as(api.reads()[0])
    shown = [f"{h}: {reply.headers[h]}" for h in ("Server", "X-Powered-By", "X-AspNet-Version") if re.search(r"\d", reply.headers.get(h, ""))
             or (h == "X-Powered-By" and h in reply.headers)]
    return verdict(shown, "No product version in the headers", "Disclosed")


@test
def t_hsts(api: Api) -> Outcome:
    over_https(api)
    reply = api.get_as(api.reads()[0])
    return verdict([] if "Strict-Transport-Security" in reply.headers else [reply], "HSTS is set", "No HSTS")


@test
def t_nosniff(api: Api) -> Outcome:
    reply = api.get_as(api.reads()[0])
    return verdict([] if reply.headers.get("X-Content-Type-Options", "").lower() == "nosniff" else [reply], "nosniff is set", "Not set")


@test
def t_logout_ok(api: Api) -> Outcome:
    session = api.session_of(api.post_login())
    if not session:
        raise Skip("No session to log out")
    reply = api.logout(session)
    return (PASS if 200 <= reply.status < 400 else FAIL), f"Logout answered {reply.status}"


# ---- negative path
@test
def t_wrong_password(api: Api) -> Outcome:
    user, _ = api.fields()
    return refused([api.post_login(api.fake(user=expand(api.login_spec["body"][user])))], api)


@test
def t_no_user_enumeration(api: Api) -> Outcome:
    user, _ = api.fields()
    real = expand(api.login_spec["body"][user])
    known, unknown_body = api.post_login(api.fake(user=real)), api.fake()
    unknown = api.post_login(unknown_body)
    if 429 in (known.status, unknown.status):
        raise Skip("The login limit was reached")
    if known.status != unknown.status:
        return FAIL, f"Known user: {known.status}, unknown user: {unknown.status}"

    def message(reply: Reply, name: str) -> str:
        return re.sub(r"[0-9a-f-]{8,}|\d+", "#", reply.text.replace(name, "USER"))
    same = message(known, real) == message(unknown, unknown_body[user])
    return (PASS, "Same status and message") if same else (FAIL, "Same status but different text")


@test
def t_empty_credentials(api: Api) -> Outcome:
    return refused([api.post_login(api.fake(user="", password=""))], api)


@test
def t_no_session(api: Api) -> Outcome:
    return denied([api.get(e) for e in api.reads(True) + _admin(api)])


def _admin(api: Api) -> list[dict[str, Any]]:
    try:
        return api.reads(admin=True)
    except Skip:
        return []


def with_token(api: Api, token: str, endpoints: list[dict[str, Any]] | None = None) -> Outcome:
    return denied([api.get(e, token) for e in endpoints or api.reads(True)])


@test
def t_garbage_token(api: Api) -> Outcome:
    return with_token(api, "mst." + secrets.token_hex(16))


def encode(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


@test
def t_altered_token(api: Api) -> Outcome:
    _, claims, token = api.jwt()
    head, _, sign = token.split(".")
    return with_token(api, f"{head}.{encode({**claims, 'role': 'admin', 'mst': 1})}.{sign}", api.answering(True))


@test
def t_unsigned_token(api: Api) -> Outcome:
    header, claims, _ = api.jwt()
    return with_token(api, f"{encode({**header, 'alg': 'none'})}.{encode(claims)}.", api.answering(True))


@test
def t_token_after_logout(api: Api) -> Outcome:
    endpoint, session = api.reads(True)[0], api.session_of(api.post_login())
    if not session or not api.get(endpoint, session).ok:
        raise Skip("No working session to end")
    reply = api.logout(session)
    if reply.status >= 400:
        raise Skip(f"Logout failed with {reply.status}")
    return denied([api.get(endpoint, session)])


@test
def t_other_user(api: Api) -> Outcome:
    owned = [e for e in api.reads(True) if e.get("owned")]
    if not owned:
        raise Skip("No endpoint of the API profile is marked owned: true")
    session = api.session_of(api.post_login(second=True))
    if not session:
        raise Skip("The second account could not log in")
    if not all(api.get_as(e).ok for e in owned):
        raise Skip("The owner cannot read the data, so the comparison means nothing")
    return denied([api.get(e, session) for e in owned], (403, 404))


@test
def t_admin_refused(api: Api) -> Outcome:
    # 401 would mean that the session was not accepted, and 404 that the path may be wrong.
    return denied([api.get(e, api.token()) for e in api.reads(admin=True)], (403,))


@test
def t_trace_refused(api: Api) -> Outcome:
    reply = api.send("TRACE", "/")
    return verdict([reply] if reply.ok else [], f"TRACE answered {reply.status}", "TRACE is accepted")


@test
def t_sql_login(api: Api) -> Outcome:
    return refused([api.post_login(api.fake(user=p, password=p)) for p in ("' OR '1'='1' -- ", "admin'--", "\" OR \"\"=\"")], api)


@test
def t_nosql_login(api: Api) -> Outcome:
    if api.login_spec.get("form"):
        raise Skip("The login is a form, not JSON")
    return refused([api.post_login(api.fake(user={"$ne": None}, password={"$ne": None})),
                    api.post_login(api.fake(user={"$gt": ""}, password={"$gt": ""}))], api)


@test
def t_sql_query(api: Api) -> Outcome:
    return no_error(with_params(api, "1' OR '1'='1"))


@test
def t_script_query(api: Api) -> Outcome:
    payload = "<script>mst1()</script>"
    replies = with_params(api, payload)
    return verdict([r for r in replies if payload in r.text and "html" in r.headers.get("Content-Type", "").lower()],
                   "Not reflected as HTML", "Reflected")


@test
def t_traversal(api: Api) -> Outcome:
    replies = with_params(api, "../../../../../../etc/passwd") + with_params(api, "..\\..\\..\\..\\windows\\win.ini")
    return verdict([r for r in replies if re.search(r"root:.*:0:0:|\[fonts\]", r.text)], "No system file content", "File content")


@test
def t_wrong_type(api: Api) -> Outcome:
    return refused([api.post_login(data=json.dumps(api.fake()), headers={"Content-Type": "text/plain"})], api)


@test
def t_broken_json(api: Api) -> Outcome:
    return refused([api.post_login(data='{"a": "b', headers={"Content-Type": "application/json"})], api)


@test
def t_foreign_origin(api: Api) -> Outcome:
    origin = "https://mst-foreign.example"
    replies = [api.get_as(e, headers={"Origin": origin}) for e in api.reads()[:3]]
    trusted = [r for r in replies if r.headers.get("Access-Control-Allow-Origin") == origin]
    risky = [r for r in trusted if r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"]
    if trusted and not risky:
        return WARNING, f"Any origin is accepted, without credentials: {trusted[0]}"
    return verdict(risky, "The foreign origin is not accepted", "Accepted with credentials")


@test
def t_login_limit(api: Api) -> Outcome:
    body = api.fake()
    replies = [api.post_login(body) for _ in range(10)]
    limited = [n for n, r in enumerate(replies, 1) if r.status in (423, 429)]
    if limited:
        return PASS, f"Limited from attempt {limited[0]}"
    if replies[-1].seconds > 3 * max(replies[0].seconds, 0.3):
        return PASS, f"Growing delay: {replies[0].seconds:.1f} s to {replies[-1].seconds:.1f} s"
    # Limits per real account are not visible here, because locking the test account would end the run.
    return WARNING, "10 wrong logins for an unknown user were not limited; check the limit for a real account"


# ---- edge cases
@test
def t_empty_body(api: Api) -> Outcome:
    return refused([api.post_login(data="", headers={"Content-Type": "application/json"})], api)


@test
def t_null_values(api: Api) -> Outcome:
    return refused([api.post_login(api.fake(user=None)), api.post_login(api.fake(password=None))], api)


@test
def t_missing_field(api: Api) -> Outcome:
    bodies = [{k: v for k, v in api.fake().items() if k != field} for field in api.fields()]
    return refused([api.post_login(b) for b in bodies], api)


@test
def t_wrong_types(api: Api) -> Outcome:
    return refused([api.post_login(api.fake(user=12345, password=12345)), api.post_login(api.fake(user=["a"], password=["b"]))], api)


@test
def t_long_value(api: Api) -> Outcome:
    return refused([api.post_login(api.fake(user="a" * 10000 + "@example.invalid"))], api)


@test
def t_large_body(api: Api) -> Outcome:
    return refused([api.post_login(api.fake(password="a" * 2_000_000))], api)


@test
def t_unicode(api: Api) -> Outcome:
    return refused([api.post_login(api.fake(user=u)) for u in ("مستخدم@example.invalid", "😀🔒@example.invalid", "a\u202eb@example.invalid")], api)


@test
def t_null_byte(api: Api) -> Outcome:
    return refused([api.post_login(api.fake(user="mst\x00admin@example.invalid"))], api)


@test
def t_padded_password(api: Api) -> Outcome:
    user, password = api.fields()
    real = expand(api.login_spec["body"])
    reply = api.post_login({**real, password: real[password] + " "})
    if api.session_of(reply):
        return WARNING, "The password was accepted with an extra space; the server trims passwords"
    return refused([reply], api)


@test
def t_nested_json(api: Api) -> Outcome:
    return refused([api.post_login(data='{"a":' * 500 + "1" + "}" * 500, headers={"Content-Type": "application/json"})], api)


@test
def t_extra_fields(api: Api) -> Outcome:
    _ = api.token()
    extra = {"role": "admin", "isAdmin": True}
    reply = api.post_login({**expand(api.login_spec["body"]), **extra})
    if reply.status >= 500:
        return FAIL, f"Server error: {reply}"
    session = api.session_of(reply)
    if not session:
        return PASS, f"Refused with {reply.status}"
    before, parts = keys_values(api.login().json()), session.split(".")
    now = keys_values(reply.json())
    if len(parts) == 3:
        before, now = before | keys_values(api.jwt()[1]), now | keys_values(b64json(parts[1]))
    gained = {x for x in now - before if x in (("role", "admin"), ("isAdmin", "True"))}
    return verdict([f"{k}={v}" for k, v in gained], "The extra fields had no effect", "The session gained")


def keys_values(data: Any) -> set[tuple[str, str]]:
    if isinstance(data, dict):
        return {(k, str(v)) for k, v in data.items() if not isinstance(v, (dict, list))} | {
            x for v in data.values() for x in keys_values(v)}
    return {x for v in data for x in keys_values(v)} if isinstance(data, list) else set()


@test
def t_negative_number(api: Api) -> Outcome:
    return no_error(with_params(api, "-1", numeric=True))


@test
def t_huge_number(api: Api) -> Outcome:
    return no_error(with_params(api, "9" * 20, numeric=True))


@test
def t_text_number(api: Api) -> Outcome:
    return no_error(with_params(api, "abc", numeric=True))


@test
def t_large_page(api: Api) -> Outcome:
    names = ("limit", "size", "per_page", "perPage", "pageSize", "page_size", "take")
    replies = [api.get_as(e, {n: 100000}) for e in api.answering() for n in names if n in (e.get("query") or {})]
    if not replies:
        raise Skip("No GET endpoint of the profile has a page size parameter")
    return verdict([f"{r}, {r.size} bytes" for r in replies if r.status >= 500 or r.size > 1_000_000], "The size is limited",
                   "Server error or response above 1 MB")


@test
def t_unknown_id(api: Api) -> Outcome:
    found = [(e, name) for e in api.answering() for name in re.findall(r"\{(\w+)\}", e["path"])]
    if not found:
        raise Skip("No GET endpoint of the profile has an identifier in its path")
    replies = [api.send("GET", api.path(e, **{n: v}), token=api.token() if e.get("auth") else None)
               for e, n in found[:5] for v in ("999999999", "0", "-1", "mst-none")]
    bad = no_error(replies)
    opened = [r for r in replies if r.ok]
    return bad if bad[0] == FAIL or not opened else (WARNING, f"An unused identifier was accepted: {opened[0]}")


@test
def t_repeated_parameter(api: Api) -> Outcome:
    replies = [api.get_as(e, {n: [v, "mst"]}) for e in api.answering() for n, v in (e.get("query") or {}).items()]
    if not replies:
        raise Skip("No GET endpoint of the profile has a query parameter")
    return no_error(replies)


@test
def t_path_variants(api: Api) -> Outcome:
    replies = []
    for endpoint in api.reads(True)[:5]:
        path = api.path(endpoint)
        normal = api.get(endpoint)
        if normal.ok:
            raise Skip(f"{path} is open without a session, see NP-04")
        if normal.status not in DENIED:  # a wrong path: its variants prove nothing
            continue
        last = path.rsplit("/", 1)
        replies += [api.send("GET", p) for p in (path + "/", "/" + path, f"{last[0]}/./{last[1]}", path.upper(), path + "%20", path + ";a=b")]
    if not replies:
        raise Skip("No private endpoint asks for a login; check the paths in the profile")
    # A web client answers every unknown path with its start page; that is not access to the data.
    opened = [r for r in replies if r.ok and "html" not in r.headers.get("Content-Type", "").lower()]
    return verdict(opened, f"No access with {len(replies)} variants", "Access was given")


@test
def t_parallel(api: Api) -> Outcome:
    endpoint = api.answering()[0]
    if endpoint.get("auth"):
        api.token()
    with ThreadPoolExecutor(10) as pool:
        replies = list(pool.map(lambda _: api.get_as(endpoint), range(10)))
    if any(r.status == 429 for r in replies):
        return PASS, "The server limits parallel requests"
    return verdict([r for r in replies if r.status != replies[0].status or r.status >= 500], f"All answered {replies[0].status}", "Unequal")


@test
def t_still_alive(api: Api) -> Outcome:
    endpoint = min(api.answering(), key=lambda e: bool(e.get("auth")))  # a public one if possible: the session may have ended
    reply = api.get_as(endpoint)
    return (PASS if reply.ok else WARNING if reply.status < 500 else FAIL), f"{reply} after all tests"


# --------------------------------------------------------------------------- profile
def sample_body(raw: str) -> tuple[dict[str, Any] | None, bool]:
    """Field names of a login body with placeholders instead of the recorded values."""
    form = False
    try:
        data = json.loads(raw)
    except ValueError:
        data, form = dict(parse_qsl(raw)), True
    if not isinstance(data, dict) or not data:
        return None, False
    result: dict[str, Any] = {}
    for key in data:
        secret = re.search(r"(?i)pass|pwd|pin$", key)
        user = re.search(r"(?i)user|mail|login|phone|mobile|identifier", key)
        result[key] = "${MST_TEST_PASSWORD}" if secret else "${MST_TEST_USERNAME}" if user else "REVIEW"
    return result, form


def token_path(data: Any, prefix: str = "") -> str | None:
    if not isinstance(data, dict):
        return None
    for key, value in data.items():
        if isinstance(value, str) and len(value) >= 16 and re.fullmatch(r"(?i)(access_?|auth_?|id_?)?(token|jwt)|session_?id", key):
            return prefix + key
    return next((p for k, v in data.items() if (p := token_path(v, f"{prefix}{k}."))), None)


def server(url: Any) -> tuple[Any, ...]:
    return url.scheme, url.hostname, url.port or {"http": 80, "https": 443}.get(url.scheme)


def build_profile(base: str, messages: list[dict[str, Any]], plan: dict[str, Any]) -> dict[str, Any]:
    """Combine the requests the application made with the endpoints found in the project."""
    root = urlsplit(base)
    profile: dict[str, Any] = {"base_url": base.rstrip("/"), "login": None, "logout": None,
                               "auth_header": "Authorization: Bearer {token}", "endpoints": []}
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for message in messages:
        request = message.get("requestHeader", "")
        first = request.split("\r\n", 1)[0].split(" ")
        url = urlsplit(first[1]) if len(first) > 1 else None
        if not url or server(url) != server(root) or "x-mst-case:" in request.lower():
            continue
        folder = root.path.rstrip("/")
        if not (url.path + "/").startswith(folder + "/") or redact(url.path) != url.path:  # outside the scope, or a secret in the path
            continue
        path = url.path.removeprefix(folder) or "/"
        method = first[0].upper()
        if method == "POST" and LOGIN_PATH.search(path) and not profile["login"]:
            body, form = sample_body(message.get("requestBody", ""))
            try:
                where = token_path(json.loads(message.get("responseBody", "")))
            except ValueError:
                where = None
            profile["login"] = {"method": method, "path": path, "form": form, "body": body, "token_path": where}
        elif LOGOUT_PATH.search(path):
            profile["logout"] = {"method": method, "path": path}
        elif method in ("GET", "POST", "PUT", "PATCH") and not re.search(r"\.(png|jpe?g|gif|svg|css|js|woff2?|ico|webp)$", path):
            query = {k: "REVIEW" if re.search(r"(?i)token|key|secret|pass", k) else redact(v) for k, v in parse_qsl(url.query)}
            found.setdefault((method, path), {"method": method, "path": path, "source": "traffic", "query": query,
                                              "auth": bool(re.search(r"(?im)^(authorization|cookie):", request))})
    for item in plan.get("endpoints", []):
        method, path = item["method"].upper(), re.sub(r":(\w+)|<(?:\w+:)?(\w+)>", lambda m: "{" + (m[1] or m[2]) + "}", item["path"])
        if method == "POST" and LOGIN_PATH.search(path) and not profile["login"]:
            profile["login"] = {"method": method, "path": path, "form": False, "token_path": "token",
                                "body": {"email": "${MST_TEST_USERNAME}", "password": "${MST_TEST_PASSWORD}"}}
        elif LOGOUT_PATH.search(path):
            profile["logout"] = profile["logout"] or {"method": method, "path": path}
        elif method in ("GET", "POST", "PUT", "PATCH"):
            found.setdefault((method, path), {"method": method, "path": path, "source": item.get("source", "project"),
                                              "query": item.get("query") or {}, "auth": item.get("auth")})
    for entry in found.values():
        if re.search(r"(?i)/admin(/|$)", entry["path"]):
            entry["admin"] = True
        names = re.findall(r"\{(\w+)\}", entry["path"])
        if names:
            entry["path_params"] = {}
        profile["endpoints"].append(entry)
    return profile


PROFILE_NOTE = """\
# API profile used by zap-tests.py. Review it before `run`; wrong data gives wrong results.
# - auth: true = needs a login, false = public, null = unknown (not tested until it is set)
# - path_params: a real value for each {name} in the path. query: normal values.
# - owned: true = data of the first test account, to be refused to the second one
# - admin: true = only for administrators
# - disposable: true = this write may be sent to the test server; add a body
# - login.token_path: where the token is in the JSON answer; empty = the session is a cookie
# - with a cookie session use auth_header: "Cookie: {token}"
# Write credentials only as ${MST_TEST_USERNAME} and ${MST_TEST_PASSWORD}.
"""


# --------------------------------------------------------------------------- run
def run_cases(api: Api, environment: str) -> dict[str, dict[str, str]]:
    results: dict[str, dict[str, str]] = {}
    for stage in stage_cases.load_stages().values():
        for case in stage["cases"]:
            method, _, name = case["verify"].partition(":")
            if method != "test":
                continue
            api.case, start = case["id"], len(api.sent)
            try:
                if environment == "production" and not case.get("production"):
                    raise Skip("Not sent to a production server")
                status, reason = TESTS[name](api)
                if status == PASS and name not in ("login_limit", "parallel") and any(r.status == 429 for r in api.sent[start:]):
                    raise Skip("The server limited the requests (429) before it looked at them; repeat the run later")
            except Skip as exc:
                status, reason = NOT_TESTED, str(exc)
            except (StageError, OSError) as exc:
                status, reason = NOT_TESTED, f"The test could not be completed: {exc}"
            except Exception as exc:  # a wrong profile entry must not cost the results of the other cases
                log.debug("details", exc_info=True)
                status, reason = NOT_TESTED, f"The test could not be completed: {type(exc).__name__}: {exc}"
            sent = api.sent[start:]
            evidence = "; ".join(map(str, sent[:6])) + (f"; and {len(sent) - 6} more" if len(sent) > 6 else "")
            if sent:
                evidence += f" (ZAP history, header X-MST-Case: {case['id']})"
            results[case["id"]] = {"status": status, "reason": reason, "evidence": redact(evidence or reason)}
            log.info("%s %-10s %s: %s", case["id"], status, case["title"], reason[:160])
    return results


def to_stage(results: dict[str, dict[str, str]], base: str) -> StageResult:
    result = StageResult(STAGE, TOOL)
    host = urlsplit(base).hostname or base
    for folder, stage in stage_cases.load_stages().items():
        if folder not in CHECKS:
            continue
        mine = [(c, results[c["id"]]) for c in stage["cases"] if c["id"] in results]
        for case, outcome in mine:
            if outcome["status"] not in (FAIL, WARNING) or not case.get("severity"):
                continue
            failed = outcome["status"] == FAIL
            result.findings.append(Finding(
                f"case:{case['id']}", f"Not met: {case['title']}", "Backend", case["severity"] if failed else "Low", host,
                f"Test {case['id']}: {case['steps']}. Expected: {case['expected']}. Actual: {outcome['reason']}.",
                outcome["evidence"], TOOL, "The server does not behave as expected for this case. The impact depends on "
                "the data behind the endpoint.", f"Change the server so that this holds: {case['expected']}. Then repeat {case['id']}.",
                CONFIRMED if failed else POTENTIAL, CHECKS[folder], "backend"))
        count = {s: sum(o["status"] == s for _, o in mine) for s in (PASS, FAIL, WARNING, NOT_TESTED)}
        text = ", ".join(f"{v} {k}" for k, v in count.items())
        ids = ", ".join(c["id"] for c, o in mine if o["status"] in (FAIL, WARNING)) or "no failed case"
        status = FAIL if count[FAIL] else WARNING if count[WARNING] else NOT_TESTED if not count[PASS] else (
            WARNING if count[NOT_TESTED] else PASS)
        result.check(CHECKS[folder], status, f"{len(mine)} cases: {text}", ids)
        result.data[folder] = count
    if any(c["status"] == NOT_TESTED for c in results.values()):
        result.status = "partial"
        result.limitations.append("Some test cases could not run; the reasons are in the test-cases folder.")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("init", "run"))
    parser.add_argument("assessment", type=Path)
    parser.add_argument("--plan", type=Path, help="project plan written by target-discovery.py (init)")
    parser.add_argument("--target", help="base URL, needed when several are in scope")
    parser.add_argument("--force", action="store_true", help="replace an existing profile (init)")
    parser.add_argument("--approve-tests", action="store_true", help="the user approved testing the target")
    args = parser.parse_args(argv)
    setup_logging()
    try:
        assessment = Assessment(args.assessment)
        setup_logging(assessment.root / "logs" / "zap-tests.log")
    except StageError as exc:
        log.error("%s", exc)
        return 2
    path = assessment.dir("zap") / "api-profile.yaml"
    try:
        import yaml

        runner = import_module("zap-runner")
        scope = assessment.meta["scope"]
        zap = runner.Zap(assessment, load_config("zap-automation.yaml"))
        zap.require()
        if args.command == "init":
            if path.is_file() and not args.force:
                raise StageError(f"{path} exists; edit it, or use --force to replace it")
            targets = [args.target] if args.target else scope["target_urls"]
            if len(targets) != 1:
                raise StageBlocked("Choose one backend with --target")
            plan = read_json(args.plan) if args.plan else {}
            if plan.get("kind"):  # the test cases tell whether they apply only to a project
                assessment.meta["input_kind"] = plan["kind"]
                assessment.save_meta()
            messages = zap.pages("JSON/core/view/messages/", "messages", 5000)
            profile = build_profile(targets[0], messages, plan)
            path.write_text(PROFILE_NOTE + yaml.safe_dump(profile, sort_keys=False, allow_unicode=True), encoding="utf-8")
            emit({"profile": str(path), "login": profile["login"], "endpoints": len(profile["endpoints"]),
                  "unknown_auth": [e["path"] for e in profile["endpoints"] if e["auth"] is None]})
            return EXIT_OK
        if not args.approve_tests:
            raise StageBlocked("Testing the backend needs the user's approval (--approve-tests)")
        environment = scope.get("environment")
        if environment not in ("staging", "test", "production"):
            raise StageBlocked("The environment of the backend is unknown; ask the user and set it in assessment.json")
        if not path.is_file():
            raise StageBlocked("No API profile; run init first")
        profile = load_config(path.name, path)
        base = str(profile.get("base_url", ""))
        if base.rstrip("/") not in [u.rstrip("/") for u in scope["target_urls"]]:
            raise StageBlocked(f"{base} is not one of the target URLs of this assessment")
        results = run_cases(Api(profile, f"http://127.0.0.1:{zap.state['port']}", zap.dir / "zap-root-ca.cer"), environment)
        result = to_stage(results, base)
        result.tool_version = zap.state["version"]
        stage_cases.save_results(assessment, results)
        assessment.save_stage(result)
        stage_cases.update(assessment)
        emit({"target": base, "environment": environment, "results": result.data,
              "failed": [k for k, v in results.items() if v["status"] == FAIL]})
        return EXIT_OK
    except StageBlocked as exc:
        if args.command == "init":
            log.error("%s", exc)
            return 3
        return finish_blocked(assessment, STAGE, TOOL, str(exc))
    except Exception as exc:
        log.debug("details", exc_info=True)
        if args.command == "init":
            log.error("%s", exc)
            return 1
        return finish_blocked(assessment, STAGE, TOOL, str(exc), "failed")


if __name__ == "__main__":
    sys.exit(main())
