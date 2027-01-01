"""Load the hyphenated scripts as modules and build assessments for tests."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

REPO = Path(__file__).resolve().parent.parent
SKILL = REPO / ".claude" / "skills" / "mobile-security-testing"
SCRIPTS, FIXTURES = SKILL / "scripts", REPO / "tests" / "fixtures"
sys.path.insert(0, str(SCRIPTS))

import msec_common as common  # noqa: E402


def load(name: str) -> ModuleType:
    module_name = name.replace("-", "_")
    if module_name not in sys.modules:
        spec = importlib.util.spec_from_file_location(module_name, SCRIPTS / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
    return sys.modules[module_name]


def new_assessment(base: Path, *extra: str) -> common.Assessment:
    known = set(base.rglob("assessment.json"))
    assert load("apk-analyzer").main([str(FIXTURES / "sample-app.apk"), "--output-dir", str(base), *extra]) == 0
    return common.Assessment((set(base.rglob("assessment.json")) - known).pop().parent)


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def zap_message(url: str, response: str = "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nSet-Cookie: sid=abc; Path=/",
                headers: str = "Authorization: Bearer SAMPLE-token-value-123456") -> dict[str, str]:
    return {"id": "1", "type": "1", "requestHeader": f"GET {url} HTTP/1.1\r\nHost: x\r\n{headers}",
            "responseHeader": response, "requestBody": "", "responseBody": ""}


def zap_alert(plugin: str, name: str, risk: str, url: str, confidence: str = "Medium", **extra: str) -> dict[str, str]:
    return {"pluginId": plugin, "alert": name, "risk": risk, "confidence": confidence, "url": url, "method": "GET",
            "description": f"{name}.", "solution": "Configure the server as described in the rule.", "sourceid": "3", **extra}
