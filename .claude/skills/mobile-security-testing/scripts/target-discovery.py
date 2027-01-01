#!/usr/bin/env python3
"""Look at an APK or a project folder and write the plan of the assessment.

    python target-discovery.py C:/Apps/app.apk --output plan.json
    python target-discovery.py /home/me/project --output plan.json

Reads files only. The plan is a proposal: correct its commands before project-runner.py uses them.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import zipfile
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

from msec_common import EXIT_OK, IS_WINDOWS, LOCAL_HOSTS as THIS_LAPTOP, StageError, emit, log, redact_obj, run, setup_logging, write_json

SKIP = {"node_modules", ".git", "build", "dist", "target", "venv", ".venv", "Pods", ".dart_tool", ".gradle", "vendor", "__pycache__",
        ".next", "coverage", "bin", "obj", "test", "tests", "__tests__"}
SOURCES = {".js", ".ts", ".mjs", ".cjs", ".py", ".java", ".kt", ".dart", ".cs", ".go", ".php", ".tsx", ".jsx"}
URL = re.compile(r"https?://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d{2,5})?(?:/[\w./~-]*)?")
# Hosts of frameworks, standards and common services: never the backend of the application.
FOREIGN = re.compile(r"(?i)(^|\.)(android\.com|google\.com|googleapis\.com|gstatic\.com|google-analytics\.com|googletagmanager\.com|app-measurement\.com|"
                     r"crashlytics\.com|doubleclick\.net|googlesyndication\.com|goo\.gle|goo\.gl|w3\.org|xml\.org|xmlpull\.org|apache\.org|"
                     r"github\.com|github\.io|githubusercontent\.com|flutter\.dev|flutter\.io|dart\.dev|pub\.dev|reactnative\.dev|reactjs\.org|react\.dev|"
                     r"facebook\.com|fb\.com|fb\.me|expo\.dev|expo\.io|npmjs\.com|npmjs\.org|nodejs\.org|mozilla\.org|whatwg\.org|ietf\.org|"
                     r"kotlinlang\.org|jetbrains\.com|java\.com|oracle\.com|sun\.com|gradle\.org|maven\.org|stackoverflow\.com|youtube\.com|"
                     r"twitter\.com|x\.com|instagram\.com|linkedin\.com|microsoft\.com|apple\.com|sentry\.io|unicode\.org|iana\.org|wikipedia\.org|"
                     r"example\.(com|org|net)|openssl\.org|adobe\.com|creativecommons\.org|opensource\.org|schema\.org|json-schema\.org|"
                     r"slf4j\.org|bouncycastle\.org|mozilla\.com|chromium\.org|webkit\.org|firebase\.com|onesignal\.com)$")
ROUTES = [
    re.compile(r"\b(?:app|router|route|server|fastify|api)\.(get|post|put|patch|delete)\(\s*['\"`](/[^'\"`]*)", re.I),       # Express, Fastify
    re.compile(r"@\w+\.(get|post|put|patch|delete)\(\s*['\"](/[^'\"]*)", re.I),                                               # FastAPI, Flask
    re.compile(r"@(Get|Post|Put|Patch|Delete)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*\"(/?[^\"]*)"),                   # Spring
    re.compile(r"Route::(get|post|put|patch|delete)\(\s*['\"](/?[^'\"]*)", re.I),                                             # Laravel
]
LOCAL_HOSTS = {*THIS_LAPTOP, "0.0.0.0", "10.0.2.2", "host.docker.internal"}
GRADLE, MAVEN = ("gradlew.bat", "mvnw.cmd") if IS_WINDOWS else ("gradlew", "mvnw")


def read(path: Path, limit: int = 2_000_000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace") if path.stat().st_size <= limit else ""
    except OSError:
        return ""


def walk(root: Path, depth: int = 7) -> Iterator[Path]:
    for folder, names, files in os.walk(root):
        level = len(Path(folder).relative_to(root).parts)
        names[:] = sorted(n for n in names if n not in SKIP) if level < depth else []
        yield from (Path(folder) / f for f in sorted(files))


def own_urls(text: str) -> set[str]:
    return {u.rstrip("./") for u in URL.findall(text)
            if (host := urlsplit(u).hostname) and not FOREIGN.search(host) and ("." in host or host == "localhost")}


def group_hosts(urls: set[str]) -> list[dict[str, Any]]:
    hosts: dict[str, list[str]] = {}
    for url in sorted(urls):
        parts = urlsplit(url)
        hosts.setdefault(f"{parts.scheme}://{parts.netloc}", []).append(parts.path or "/")
    # Hosts that look like an API first.
    return [{"base_url": h, "paths": sorted(set(p))[:20]} for h, p in
            sorted(hosts.items(), key=lambda i: (not re.search(r"(?i)api|backend|staging|dev|test", i[0] + "".join(i[1])), i[0]))]


# --------------------------------------------------------------------------- APK
def discover_apk(path: Path) -> dict[str, Any]:
    urls: set[str] = set()
    with zipfile.ZipFile(path) as apk:
        names = apk.namelist()
        for info in apk.infolist():
            name = info.filename
            if re.search(r"(\.dex|libapp\.so|resources\.arsc|\.bundle|\.json|\.js|\.properties|\.xml|\.env|\.html)$", name) and info.file_size < 150_000_000:
                data = apk.read(info)
                urls |= own_urls(data.decode("latin-1"))
                if name.endswith((".arsc", ".xml", ".so", ".bundle")):  # these can hold UTF-16 text
                    urls |= own_urls(data.decode("utf-16-le", "ignore"))
    framework = ("Flutter" if any(n.endswith("libflutter.so") for n in names) else
                 "React Native" if any(n.endswith(("index.android.bundle", "libreactnativejni.so", "libreactnative.so")) for n in names) else
                 "Web application (Capacitor or Cordova)" if any(n.startswith(("assets/public/", "assets/www/")) for n in names) else "Native")
    return {"kind": "apk", "apk": str(path), "framework": framework, "hosts": group_hosts(urls)}


# --------------------------------------------------------------------------- project
def env_files(folder: Path) -> list[Path]:
    return [p for p in sorted(folder.glob(".env*")) if p.is_file() and not re.search(r"example|sample|template", p.name)]


def remote_services(folder: Path) -> list[dict[str, str]]:
    """Databases and services outside this laptop: tests would change their data."""
    found = []
    files = [*env_files(folder), *folder.glob("src/main/resources/application*.*"), *folder.glob("appsettings*.json")]
    for path in files:
        for line in read(path).splitlines():
            for scheme, host in re.findall(r"\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|sqlserver|amqps?)://(?:[^@\s/\"']*@)?([\w.-]+)", line):
                if host not in LOCAL_HOSTS and "." in host:
                    found.append({"file": str(path), "service": scheme, "host": host})
            match = re.match(r"\s*\"?([\w.]*(?:DB|DATABASE|MYSQL|PG|POSTGRES|MONGO|REDIS)[\w.]*HOST\w*|PGHOST)\"?\s*[=:]\s*[\"']?([\w.-]+)", line, re.I)
            if match and match[2] not in LOCAL_HOSTS and "." in match[2]:
                found.append({"file": str(path), "service": match[1], "host": match[2]})
    return [dict(t) for t in dict.fromkeys(tuple(f.items()) for f in found)]


def find_port(folder: Path, default: int) -> int:
    for path in env_files(folder):
        if match := re.search(r"^\s*(?:APP_|SERVER_|HTTP_)?PORT\s*=\s*[\"']?(\d{2,5})", read(path), re.M):
            return int(match[1])
    for path in walk(folder, 4):
        if path.suffix in SOURCES or path.name.startswith("application"):
            if match := re.search(r"PORT\)?\s*(?:\|\||\?\?|,)\s*[\"']?(\d{4,5})|\.listen\(\s*(\d{4,5})|^server\.port\s*=\s*(\d{4,5})", read(path), re.M):
                return int(next(filter(None, match.groups())))
    return default


def node_manager(folder: Path) -> tuple[str, list[str]]:
    for lock, name, install in (("pnpm-lock.yaml", "pnpm", ["pnpm", "install", "--frozen-lockfile"]), ("yarn.lock", "yarn", ["yarn", "install", "--frozen-lockfile"]),
                                ("package-lock.json", "npm", ["npm", "ci"])):
        if (folder / lock).is_file():
            return name, install
    return "npm", ["npm", "install", "--no-package-lock"]  # no new file in the project


def backend(folder: Path) -> dict[str, Any] | None:
    """How to install and start the backend in this folder, or None."""
    def plan(framework: str, port: int, start: list[str], install: list[list[str]] | None = None, needs: str = "", **extra: Any) -> dict[str, Any]:
        port = find_port(folder, port)
        return {"dir": str(folder), "framework": framework, "install": install or [], "start": [s.replace("{port}", str(port)) for s in start],
                "env": {}, "port": port, "base_url": f"http://127.0.0.1:{port}", "needs": [needs] if needs else [],
                "remote_services": remote_services(folder), **extra}

    package = folder / "package.json"
    if package.is_file():
        try:
            data = json.loads(read(package))
        except ValueError:
            return None
        names = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        framework = next((n for n in ("@nestjs/core", "express", "fastify", "koa", "@hapi/hapi", "hono", "@adonisjs/core", "@strapi/strapi") if n in names), None)
        script = next((s for s in ("start:dev", "dev", "start", "serve", "develop") if s in data.get("scripts", {})), None)
        if framework and "react-native" not in names and "expo" not in names:
            manager, install = node_manager(folder)
            start = [manager, "run", script] if script else ["node", data.get("main") or "index.js"]
            return plan(framework, 1337 if "strapi" in framework else 3000, start, [install], "node")
        return None
    python_files = [p for p in (folder / "requirements.txt", folder / "pyproject.toml") if p.is_file()]
    requirements = "".join(map(read, python_files)).lower()
    install = [["{python}", "-m", "pip", "install", "-r", "requirements.txt"]] if (folder / "requirements.txt").is_file() else [["{python}", "-m", "pip", "install", "."]]
    if (folder / "manage.py").is_file():
        return plan("Django", 8000, ["{python}", "manage.py", "runserver", "127.0.0.1:{port}", "--noreload"], install)
    for framework in ("fastapi", "flask"):
        if framework in requirements:
            for path in walk(folder, 3):
                if path.suffix == ".py" and (match := re.search(rf"^(\w+)\s*=\s*{framework}\(", read(path), re.M | re.I)):
                    module = ".".join(path.relative_to(folder).with_suffix("").parts)
                    start = (["{python}", "-m", "uvicorn", f"{module}:{match[1]}", "--host", "127.0.0.1", "--port", "{port}"] if framework == "fastapi" else
                             ["{python}", "-m", "flask", "--app", f"{module}:{match[1]}", "run", "--host", "127.0.0.1", "--port", "{port}"])
                    return plan(framework, 8000 if framework == "fastapi" else 5000, start, install)
    gradle = read(folder / "build.gradle") + read(folder / "build.gradle.kts")
    if "org.springframework.boot" in gradle:
        return plan("Spring Boot", 8080, [str(folder / GRADLE), "bootRun"], needs="java")
    if "spring-boot" in read(folder / "pom.xml"):
        return plan("Spring Boot", 8080, [str(folder / MAVEN) if (folder / MAVEN).is_file() else "mvn", "spring-boot:run"], needs="java")
    for project in folder.glob("*.csproj"):
        if "Microsoft.NET.Sdk.Web" in read(project):
            return plan("ASP.NET Core", 5000, ["dotnet", "run", "--project", project.name, "--urls", "http://127.0.0.1:{port}"], needs="dotnet")
    if (folder / "artisan").is_file():
        return plan("Laravel", 8000, ["php", "artisan", "serve", "--host=127.0.0.1", "--port={port}"], [["composer", "install"]], "php")
    if (folder / "go.mod").is_file() and re.search(r"gin-gonic|labstack/echo|gofiber|go-chi|gorilla/mux|net/http", read(folder / "go.mod") + read(folder / "main.go")):
        return plan("Go", 8080, ["go", "run", "."], needs="go")
    return None


def frontend(folder: Path) -> dict[str, Any] | None:
    """How to build an APK from this folder, or None."""
    def plan(framework: str, build: list[dict[str, Any]], apk: str, needs: list[str], note: str = "") -> dict[str, Any]:
        return {"dir": str(folder), "framework": framework, "build": build, "env": {}, "apk": apk, "needs": needs, "note": note}

    def step(*command: str, cwd: Path = folder) -> dict[str, Any]:
        return {"dir": str(cwd), "command": list(command)}

    if re.search(r"^\s*flutter:\s*$", read(folder / "pubspec.yaml"), re.M) and (folder / "android").is_dir():
        return plan("Flutter", [step("flutter", "build", "apk", "--debug")], "build/app/outputs/flutter-apk/app-debug.apk", ["flutter", "java"],
                    "Flutter ignores the system proxy; use zap-runner.py configure-device --backend-port")
    package = read(folder / "package.json")
    android = folder / "android"
    gradle = str(android / GRADLE)
    if re.search(r"\"(react-native|expo)\"\s*:", package):
        install = step(*node_manager(folder)[1])
        if not android.is_dir():
            return plan("Expo", [install], "android/app/build/outputs/apk/release/*.apk", ["node", "java"],
                        "There is no android folder. 'npx expo prebuild -p android' creates it and changes the project: ask the user first")
        # A debug build loads its code from a development server, so a release build is tested.
        return plan("React Native", [install, step(gradle, "assembleRelease", cwd=android)], "android/app/build/outputs/apk/release/*.apk", ["node", "java"])
    if "@capacitor/android" in package and android.is_dir():
        return plan("Capacitor", [step(*node_manager(folder)[1]), step("npm", "run", "build"), step("npx", "cap", "sync", "android"),
                                  step(gradle, "assembleDebug", cwd=android)], "android/app/build/outputs/apk/debug/*.apk", ["node", "java"])
    if (folder / "settings.gradle").is_file() or (folder / "settings.gradle.kts").is_file():
        if any("com.android.application" in read(p) or "android.application" in read(p) for p in [*folder.glob("*/build.gradle"), *folder.glob("*/build.gradle.kts")]):
            return plan("Android (Gradle)", [step(str(folder / GRADLE), "assembleDebug")], "*/build/outputs/apk/**/*.apk", ["java"])
    return None


def api_files(root: Path) -> tuple[list[str], list[dict[str, Any]]]:
    """Endpoints from OpenAPI files, which state whether a login is needed."""
    import yaml

    files, endpoints = [], []
    for path in walk(root):
        if path.suffix not in (".json", ".yaml", ".yml") or not re.search(r"openapi|swagger|api", path.name, re.I):
            continue
        text = read(path, 10_000_000)
        if not re.search(r"[\"']?(openapi|swagger)[\"']?\s*:", text):
            continue
        try:
            data = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
            paths = data["paths"].items()
        except (ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError):
            log.warning("%s looks like an API description but cannot be read", path)
            continue
        files.append(str(path))
        for route, operations in paths:
            for method, operation in (operations or {}).items():
                if method in ("get", "post", "put", "patch", "delete") and isinstance(operation, dict):
                    security = operation.get("security", data.get("security"))
                    query = {p["name"]: p.get("example", (p.get("schema") or {}).get("default", (p.get("schema") or {}).get("example", "1")))
                             for p in operation.get("parameters") or [] if isinstance(p, dict) and p.get("in") == "query"}
                    endpoints.append({"method": method.upper(), "path": route, "auth": bool(security), "query": query, "source": path.name})
    return files, endpoints


def nest_routes(text: str) -> Iterator[tuple[str, str]]:
    if controller := re.search(r"@Controller\(\s*(?:['\"`]([^'\"`]*)['\"`])?", text):
        for method, path in re.findall(r"@(Get|Post|Put|Patch|Delete)\(\s*(?:['\"`]([^'\"`]*)['\"`])?\s*\)", text):
            yield method, "/" + "/".join(p.strip("/") for p in (controller[1] or "", path) if p.strip("/"))


def discover_project(root: Path) -> dict[str, Any]:
    folders = [root] + sorted({p.parent for p in walk(root, 4) if p.name in (
        "package.json", "pubspec.yaml", "requirements.txt", "pyproject.toml", "manage.py", "pom.xml", "build.gradle", "build.gradle.kts",
        "settings.gradle", "settings.gradle.kts", "artisan", "go.mod") or p.suffix == ".csproj"} - {root})
    backends = [b for f in folders if (b := backend(f))]
    frontends = [f for d in folders if (f := frontend(d))]
    # The android folder of Flutter or React Native is a Gradle project too; the outer one is the application.
    frontends = [f for f in frontends if not any(o is not f and Path(o["dir"]) in Path(f["dir"]).parents for o in frontends)]
    files, endpoints = api_files(root)
    urls: set[str] = set()
    for path in walk(root):
        if path.suffix in SOURCES or path.name.startswith(".env") or path.suffix in (".xml", ".properties", ".json", ".yaml"):
            text = read(path)
            if any(Path(f["dir"]) in path.parents for f in frontends):
                urls |= own_urls(text)
            if path.suffix in SOURCES and not files and any(Path(b["dir"]) in path.parents for b in backends):
                routes = [m for pattern in ROUTES for m in pattern.findall(text)] + list(nest_routes(text))
                endpoints += [{"method": m.upper(), "path": "/" + p.lstrip("/"), "auth": None, "source": path.name} for m, p in routes]
    tracked = run(["git", "-C", root, "ls-files"], timeout=30).out.splitlines() if shutil.which("git") else []
    warnings = []
    if not backends:
        warnings.append("No backend was recognised. Add it to `backends`, or use the address of a running server.")
    if not frontends:
        warnings.append("No Android application was recognised. Add it to `frontends`.")
    if endpoints and not files:
        warnings.append("Endpoints were read from source code: a prefix such as /api may be missing, and it is unknown which need a login.")
    if remote := [r for b in backends for r in b["remote_services"]]:
        warnings.append("The backend uses services outside this laptop, so tests would change data there: " + ", ".join(sorted({r["host"] for r in remote})))
    for plan in frontends:
        hosts = {urlsplit(u).hostname for u in urls}
        if backends and "10.0.2.2" in hosts:
            warnings.append(f"{plan['framework']}: 10.0.2.2 works only on an emulator. On a phone the application must use 127.0.0.1.")
    unique = {(e["method"], e["path"]): e for e in endpoints}
    return {"kind": "project", "root": str(root), "backends": backends, "frontends": frontends, "hosts": group_hosts(urls), "openapi": files,
            "endpoints": list(unique.values())[:300], "warnings": warnings,
            "tracked_secret_files": [t for t in tracked if re.search(r"(^|/)\.env(\.(?!example|sample|template)\w+)?$|\.(jks|keystore|pem|p12)$|google-services\.json$", t)]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", type=Path, help="APK file or project folder")
    parser.add_argument("--output", type=Path, help="file for the plan; not inside the project")
    args = parser.parse_args(argv)
    setup_logging()
    target = args.target.expanduser().resolve()
    try:
        if target.is_dir():
            plan = discover_project(target)
        elif target.is_file() and zipfile.is_zipfile(target):
            plan = redact_obj(discover_apk(target))
        else:
            raise StageError(f"Neither an APK nor a folder: {target}")
    except (StageError, zipfile.BadZipFile) as exc:
        log.error("%s", exc)
        return 2
    if args.output:
        write_json(args.output, plan)
        log.info("Plan written to %s", args.output)
    emit(plan)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
