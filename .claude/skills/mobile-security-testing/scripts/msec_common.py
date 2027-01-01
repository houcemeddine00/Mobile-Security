"""Shared building blocks for the mobile-security-testing scripts.

Only the standard library is imported at module level so that environment-check.py
can run (and report what is missing) before any dependency is installed.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import quote, quote_plus, urlsplit

SKILL_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = SKILL_ROOT / "config"
IS_WINDOWS = os.name == "nt"
TOOLS_ROOT = Path.home() / ".local" / "share" / "mst"  # tools that setup-tools.py downloads
STAGE_DIRS = ("input", "mobsf", "adb", "frida", "zap", "test-cases", "findings", "screenshots", "logs", "final-report")

PASS, FAIL, WARNING, NOT_TESTED, BLOCKED = "PASS", "FAIL", "WARNING", "NOT TESTED", "BLOCKED"
CHECK_STATUSES = (PASS, FAIL, WARNING, NOT_TESTED, BLOCKED)

SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")

CONFIRMED = "Confirmed vulnerability"
POTENTIAL = "Potential vulnerability"
OBSERVATION = "Informational observation"
FALSE_POSITIVE = "False-positive candidate"
VERIFICATIONS = (CONFIRMED, POTENTIAL, OBSERVATION, FALSE_POSITIVE)

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_BLOCKED = 0, 1, 2, 3

# Test-account credentials are only ever read from these variables, never from arguments.
CREDENTIAL_ENV = ("MST_TEST_USERNAME", "MST_TEST_PASSWORD", "MST_TEST_TOKEN", "MST_TEST2_USERNAME", "MST_TEST2_PASSWORD")
SECRET_ENV = CREDENTIAL_ENV + ("MOBSF_API_KEY", "ZAP_API_KEY")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")

log = logging.getLogger("mst")


class StageError(RuntimeError):
    """The stage failed unexpectedly."""


class StageBlocked(StageError):
    """The stage cannot run: missing tool, device or approval."""


# --------------------------------------------------------------------------- redaction
# Quotes as they look in plain text, in JSON inside JSON, and in HTML reports.
_QUOTE = r"""(?:\\?["']|&quot;|&\#3[49];|&\#x2[27];)"""
SENSITIVE_PATTERNS: dict[str, re.Pattern[str]] = {
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    "bearer-token": re.compile(r"(?i)\bbearer\s+(?!\[REDACTED)[A-Za-z0-9._~+/=-]{12,}"),
    "basic-auth": re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/]{12,}={0,2}"),
    "google-api-key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)?"),
    # A quoted value is removed up to its closing quote, whatever it contains.
    "credential-assignment": re.compile(
        rf"(?i){_QUOTE}?\b(?:password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|"
        r"refresh[_-]?token|auth[_-]?token|session[_-]?id|sessionid|otp|pin)\b"
        rf"{_QUOTE}?\s*[=:]\s*(?:{_QUOTE}(?!\[REDACTED)(?:(?!{_QUOTE})[^\r\n<>]){{4,200}}{_QUOTE}|"
        rf"{_QUOTE}?(?!\[REDACTED)[^\s\"'&,;}}{{<>\\]{{4,}})"
    ),
}


def mask(value: str) -> str:
    """Describe a secret without revealing it; the hash prefix lets reviewers match it to raw evidence."""
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:8]
    return f"[REDACTED len={len(value)} sha256={digest}]"


def _known_secrets() -> list[tuple[str, str]]:
    """(text, variable) of each credential, also as it looks inside JSON, HTML and URLs. The longest comes first, so that
    a user name that is part of the password does not leave the rest of the password behind."""
    forms: dict[str, str] = {}
    for name in SECRET_ENV:
        value = os.environ.get(name)
        if value and len(value) >= 4:
            for form in (value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1], html.escape(value),
                         quote(value, safe=""), quote_plus(value)):
                forms.setdefault(form, name)
    return sorted(forms.items(), key=lambda item: -len(item[0]))


def redact(text: str) -> str:
    """Remove known credentials and anything shaped like a secret from text."""
    for value, name in _known_secrets():
        text = text.replace(value, f"[REDACTED {name}]")
    for name, pattern in SENSITIVE_PATTERNS.items():
        text = pattern.sub(f"[REDACTED {name}]", text)
    return text


def redact_obj(obj: Any) -> Any:
    """Apply redact() to every string in a JSON-like structure."""
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v) for v in obj]
    return obj


def redact_file(path: Path) -> None:
    """Replace a report by its redacted text. A container may own the file, so it is deleted and not overwritten."""
    text = redact(path.read_text(encoding="utf-8", errors="replace"))
    path.unlink()
    path.write_text(text, encoding="utf-8")


def sensitive_matches(text: str) -> list[str]:
    return [name for name, pattern in SENSITIVE_PATTERNS.items() if pattern.search(text)]


class _RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def setup_logging(log_file: Path | None = None, verbose: bool = False) -> None:
    root = logging.getLogger("mst")
    root.setLevel(logging.DEBUG)
    root.handlers.clear()
    fmt = _RedactingFormatter("%(asctime)s %(levelname)-7s %(message)s")
    console = logging.StreamHandler(sys.stderr)
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(fmt)
    root.addHandler(console)
    if log_file:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(log_file, encoding="utf-8")
        handler.setFormatter(fmt)
        root.addHandler(handler)


# --------------------------------------------------------------------------- files and config
def now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def file_digest(path: Path, algorithm: str = "sha256") -> str:
    digest = hashlib.new(algorithm, usedforsecurity=False)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return path


def load_config(name: str, override: str | Path | None = None) -> dict[str, Any]:
    """Load config/<name>, or a user-supplied replacement."""
    try:
        import yaml
    except ImportError as exc:
        raise StageBlocked("PyYAML is not installed: python -m pip install -r requirements.txt") from exc
    path = Path(override) if override else CONFIG_DIR / name
    if not path.is_file():
        raise StageError(f"Configuration file not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise StageError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise StageError(f"{path} must contain a YAML mapping")
    return data


# --------------------------------------------------------------------------- processes and tools
@dataclass
class CmdResult:
    args: list[str]
    code: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.code == 0

    @property
    def text(self) -> str:
        return (self.out + ("\n" + self.err if self.err else "")).strip()


def run(args: Sequence[str | Path], timeout: float = 60, cwd: Path | None = None,
        env: dict[str, str] | None = None) -> CmdResult:
    """Run a command without a shell. Failures are returned (and logged), never raised."""
    argv = [str(a) for a in args]
    log.debug("run: %s", subprocess.list2cmdline(argv))
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, cwd=cwd, stdin=subprocess.DEVNULL,
                              env={**os.environ, **(env or {})})
        out, err = (raw.decode("utf-8", "replace").replace("\r\n", "\n") for raw in (proc.stdout, proc.stderr))
        result = CmdResult(argv, proc.returncode, out, err)
    except FileNotFoundError:
        result = CmdResult(argv, 127, "", f"command not found: {argv[0]}")
    except OSError as exc:  # not executable, or built for another processor
        result = CmdResult(argv, 126, "", f"cannot run {argv[0]}: {exc}")
    except subprocess.TimeoutExpired:
        result = CmdResult(argv, 124, "", f"timed out after {timeout}s: {argv[0]}")
    if not result.ok:
        log.debug("exit %s: %s", result.code, result.text[:500])
    return result


def stop_tree(pid: int) -> None:
    """Stop a process that a script started with start_new_session, with its children."""
    if IS_WINDOWS:
        run(["taskkill", "/PID", str(pid), "/T", "/F"], timeout=30)
        return
    try:
        os.killpg(pid, signal.SIGTERM)
        for _ in range(20):
            time.sleep(0.25)
            try:
                os.waitpid(pid, os.WNOHANG)  # our own child stays in the group as a zombie until it is collected
            except ChildProcessError:
                pass
            os.killpg(pid, 0)
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):  # macOS answers "not permitted" for a group of zombies
        pass


def process_started(pid: int) -> str | None:
    """Start time of a running process, or None. Process numbers are reused, so only both together identify a process."""
    if IS_WINDOWS:
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32")
        kernel.OpenProcess.restype = wintypes.HANDLE
        handle = wintypes.HANDLE(kernel.OpenProcess(0x1000, False, pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            code, times = wintypes.DWORD(), [wintypes.FILETIME() for _ in range(4)]
            kernel.GetExitCodeProcess(handle, ctypes.byref(code))
            if code.value != 259 or not kernel.GetProcessTimes(handle, *map(ctypes.byref, times)):  # 259: still active
                return None
            return str(times[0].dwHighDateTime << 32 | times[0].dwLowDateTime)
        finally:
            kernel.CloseHandle(handle)
    try:
        state, *fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace").rpartition(")")[2].split()
        return None if state == "Z" else fields[18]
    except (OSError, IndexError, ValueError):
        pass
    state, _, started = run(["ps", "-o", "stat=", "-o", "lstart=", "-p", str(pid)], env={"LC_ALL": "C"}).out.strip().partition(" ")
    return started.strip() or None if not state.startswith("Z") else None


def extend_path() -> None:
    """Add the folders that an installer put on PATH after this terminal was opened."""
    folders: list[str] = []
    if IS_WINDOWS:
        import winreg

        for root, key in ((winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
                          (winreg.HKEY_CURRENT_USER, "Environment")):
            try:
                with winreg.OpenKey(root, key) as handle:
                    folders += os.path.expandvars(winreg.QueryValueEx(handle, "Path")[0]).split(os.pathsep)
            except OSError:
                continue
    elif sys.platform == "darwin":
        folders = ["/opt/homebrew/bin", "/usr/local/bin"]
    known = os.environ.get("PATH", "").split(os.pathsep)
    seen = {os.path.normcase(p.rstrip("\\/")) for p in known}
    new = [f for f in folders if f and os.path.normcase(f.rstrip("\\/")) not in seen and os.path.isdir(f)]
    if new:
        os.environ["PATH"] = os.pathsep.join([*known, *dict.fromkeys(new)])


extend_path()


def venv_executable(venv: Path, name: str = "python") -> Path:
    return venv / "Scripts" / f"{name}.exe" if IS_WINDOWS else venv / "bin" / name


def venv_python(name: str) -> Path:
    """Python of a virtual environment that setup-tools.py manages."""
    return venv_executable(Path.home() / ".venvs" / name)


def java_folders() -> list[Path]:
    """Folders that can hold a java program, best first."""
    home = os.environ.get("JAVA_HOME")
    folders = [Path(home) / "bin"] if home else []
    # /usr/bin/java of macOS is a stub that exists without a JDK; the real ones are in JavaVirtualMachines.
    folders += [Path(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p and not (sys.platform == "darwin" and p == "/usr/bin")]
    if IS_WINDOWS:
        base = Path(os.environ.get("ProgramFiles", "C:/Program Files"))
        patterns = [(base / vendor, "*/bin") for vendor in ("Eclipse Adoptium", "Java", "Microsoft")]
    elif sys.platform == "darwin":
        patterns = [(root / "Library/Java/JavaVirtualMachines", "*/Contents/Home/bin") for root in (Path("/"), Path.home())]
        patterns += [(Path(prefix), "openjdk*/bin") for prefix in ("/opt/homebrew/opt", "/usr/local/opt")]
    else:
        patterns = [(Path("/usr/lib/jvm"), "*/bin")]
    return folders + [p for root, pattern in patterns for p in sorted(root.glob(pattern), reverse=True)]


def find_java(minimum: int = 17) -> Path | None:
    """A Java that really runs and is new enough; 17 is what ZAP needs. An old one can come first on PATH."""
    for path in dict.fromkeys(folder / ("java.exe" if IS_WINDOWS else "java") for folder in java_folders()):
        if path.is_file():
            result = run([path, "-version"], timeout=20)
            match = re.search(r'version "(?:1\.)?(\d+)', result.text)
            if result.ok and match and int(match[1]) >= minimum:
                return path
    return None


def find_mobsf() -> Path | None:
    """The native MobSF server, which needs no Docker."""
    path = venv_executable(Path.home() / ".venvs" / "mobsf", "mobsf")
    return path if path.is_file() else None


def sdk_root() -> Path | None:
    candidates = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    if os.environ.get("LOCALAPPDATA"):
        candidates.append(str(Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk"))
    candidates += [str(Path.home() / "Android" / "Sdk"), str(Path.home() / "Library" / "Android" / "sdk")]
    return next((Path(c) for c in candidates if c and Path(c).is_dir()), None)


def _version_key(path: Path) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", path.name))


def find_adb() -> Path | None:
    found = shutil.which("adb")
    if found:
        return Path(found)
    root = sdk_root()
    hits = [p for base in (root, TOOLS_ROOT) if base for p in sorted((base / "platform-tools").glob("adb*"))]
    return next((p for p in hits if p.stem == "adb" and p.is_file()), None)


def find_build_tool(relative: str) -> Path | None:
    """Newest copy of a build-tools file, e.g. 'aapt2' or 'lib/apksigner.jar'."""
    root = sdk_root()
    if root and (root / "build-tools").is_dir():
        for version in sorted((root / "build-tools").iterdir(), key=_version_key, reverse=True):
            for name in (relative, relative + ".exe"):
                if (version / name).is_file():
                    return version / name
    found = shutil.which(relative)
    return Path(found) if found else None


def find_zap_jar() -> Path | None:
    """Locate a native ZAP installation."""
    roots = [os.environ.get("ZAP_HOME"), "/usr/share/zaproxy", "/opt/zaproxy", "/Applications/ZAP.app/Contents/Java",
             *map(str, sorted((TOOLS_ROOT / "zap").glob("ZAP_*"), key=_version_key, reverse=True))]
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(var):
            roots += [str(Path(os.environ[var]) / "ZAP" / "Zed Attack Proxy"), str(Path(os.environ[var]) / "ZAP")]
    for root in filter(None, roots):
        jars = sorted(Path(root).glob("zap-*.jar"), key=_version_key)
        if jars:
            return jars[-1]
    return None


def is_local(url: str) -> bool:
    return urlsplit(url).hostname in LOCAL_HOSTS


def docker_ready() -> tuple[bool, str]:
    """(usable, detail). The CLI alone is not enough: the engine must answer."""
    if not shutil.which("docker"):
        return False, "docker CLI not found"
    result = run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=20)
    if result.ok and result.out.strip():
        return True, result.out.strip()
    return False, "Docker is installed but its engine is not running: " + (result.err or result.out).strip()[:200]


# --------------------------------------------------------------------------- result model
@dataclass
class Check:
    """Outcome of one entry of config/security-checks.yaml."""
    id: str
    status: str
    reason: str
    evidence: str = ""
    tool: str = ""

    def __post_init__(self) -> None:
        if self.status not in CHECK_STATUSES:
            raise ValueError(f"Invalid check status: {self.status}")
        if self.status in (PASS, FAIL) and not self.evidence:
            raise ValueError(f"{self.id}: {self.status} requires evidence")


@dataclass
class Finding:
    """One normalised tool finding. `key` identifies the underlying issue across tools."""
    key: str
    title: str
    category: str
    severity: str
    component: str
    description: str
    evidence: str
    source_tool: str
    risk: str
    remediation: str
    verification: str = POTENTIAL
    check_id: str = ""
    layer: str = "mobile"  # mobile | backend
    references: list[str] = field(default_factory=list)
    original: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity}")
        if self.verification not in VERIFICATIONS:
            raise ValueError(f"Invalid verification status: {self.verification}")
        if not self.evidence:
            raise ValueError(f"Finding '{self.title}' has no evidence")


@dataclass
class StageResult:
    stage: str
    tool: str
    tool_version: str = "unknown"
    status: str = "completed"  # completed | partial | blocked | failed
    mode: str = "live"         # live | imported | mock
    started: str = field(default_factory=now_iso)
    finished: str = ""
    checks: list[Check] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)

    def check(self, check_id: str, status: str, reason: str, evidence: str = "") -> None:
        self.checks.append(Check(check_id, status, reason, evidence, self.tool))

    def to_dict(self) -> dict[str, Any]:
        return redact_obj(asdict(self))


class Assessment:
    """A timestamped assessment directory and its metadata."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.meta_path = self.root / "assessment.json"
        if not self.meta_path.is_file():
            raise StageError(f"Not an assessment directory (assessment.json missing): {self.root}")
        self.meta: dict[str, Any] = read_json(self.meta_path)

    @classmethod
    def create(cls, base: Path, app_name: str, meta: dict[str, Any]) -> "Assessment":
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", app_name).strip("-.").lower() or "application"
        stamp = dt.datetime.now().strftime("%Y-%m-%d_%H%M%S")
        root = base / slug / stamp
        suffix = 1
        while root.exists():
            suffix += 1
            root = base / slug / f"{stamp}-{suffix}"
        for name in STAGE_DIRS:
            (root / name).mkdir(parents=True)
        root.chmod(0o700)  # raw evidence: not for other users of a shared computer (no effect on Windows)
        # Raw evidence can hold secrets; keep it out of version control wherever it is created.
        (root / ".gitignore").write_text("*\n", encoding="utf-8")
        write_json(root / "assessment.json", redact_obj(meta))
        return cls(root)

    def dir(self, name: str) -> Path:
        path = self.root / name
        path.mkdir(parents=True, exist_ok=True)
        return path

    def save_meta(self) -> None:
        write_json(self.meta_path, redact_obj(self.meta))

    def save_stage(self, result: StageResult) -> Path:
        result.finished = now_iso()
        path = write_json(self.dir("findings") / f"stage-{result.stage}.json", result.to_dict())
        log.info("Stage %s: %s (%d checks, %d findings) -> %s", result.stage, result.status,
                 len(result.checks), len(result.findings), path)
        return path

    def load_stage(self, stage: str) -> dict[str, Any] | None:
        path = self.root / "findings" / f"stage-{stage}.json"
        return read_json(path) if path.is_file() else None

    def stages(self) -> Iterable[dict[str, Any]]:
        for path in sorted((self.root / "findings").glob("stage-*.json")):
            yield read_json(path)


def exported_finding(kind: str, items: list[tuple[str, str]], tool: str, **extra: Any) -> Finding:
    """One finding per component type: an application can export hundreds of activities.

    items holds (component name, evidence) pairs.
    """
    plural = {"activity": "activities"}.get(kind, kind + "s")
    shown = "".join(f"\n- {name} [{why}]" for name, why in items[:15])
    more = f"\n- and {len(items) - 15} more (full list in the stage result)" if len(items) > 15 else ""
    return Finding(
        key=f"exported:{kind}", title=f"Exported {plural} without permission protection",
        category="Platform interaction", severity="Medium" if kind == "content provider" else "Low",
        component=items[0][0] if len(items) == 1 else f"{len(items)} {plural}",
        description=f"{len(items)} {plural if len(items) > 1 else kind} can be reached by any application on the device.",
        evidence=f"AndroidManifest.xml:{shown}{more}", source_tool=tool,
        risk="Another application may reach internal functions or data. The impact depends on how each component "
             "handles untrusted input, which needs manual review.",
        remediation="Set android:exported=false where external access is not needed; otherwise require a "
                    "signature-level permission and validate all input.",
        verification=POTENTIAL, check_id="STATIC-EXPORTED", references=["MASVS-PLATFORM-1", "CWE-926"], **extra)


def stage_check_ids(stage: str) -> list[str]:
    return [c["id"] for c in load_config("security-checks.yaml")["checks"] if stage in c["stages"]]


def finish_blocked(assessment: Assessment, stage: str, tool: str, reason: str, status: str = "blocked") -> int:
    """Record why a stage did not run, so that the report never silently omits it."""
    log.error("Stage %s %s: %s", stage, status, reason)
    result = StageResult(stage=stage, tool=tool, status=status, limitations=[f"{tool}: {reason}"])
    for check_id in stage_check_ids(stage):
        result.check(check_id, BLOCKED, reason)
    previous = assessment.load_stage(stage)
    if previous and previous["status"] in ("completed", "partial"):
        log.warning("Keeping the earlier %s result of stage %s", previous["status"], stage)
    else:
        assessment.save_stage(result)
    return EXIT_BLOCKED if status == "blocked" else EXIT_ERROR


def emit(data: Any) -> None:
    """Print machine-readable output on stdout; logs go to stderr."""
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    print(json.dumps(redact_obj(data), indent=2, ensure_ascii=False, default=str))
