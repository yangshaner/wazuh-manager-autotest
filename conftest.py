import json
import platform
import datetime
import re
import threading

import pytest
import warnings
import urllib3
import sys
import allure
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore", category=DeprecationWarning)

from fixture.login_fixture import (
    config, api_factory, login_api, token,
    agent_api, manager_api, rule_api, decoder_api, alert_api, cluster_api, security_api,
    case_executor, attacker_client, low_priv_client, low_priv_token,
)
from core.model.context import Context
from core.exceptions import ApiRequestError
from api.indexer_api import IndexerError
from common.ssh_client import SshError


@pytest.fixture(autouse=True)
def setup_teardown(request):
    test_name = request.node.name
    test_module = request.node.module.__name__
    Context.set("last_request", None)
    Context.set("last_response", None)
    print(f"\nstart test... test_module: {test_module}, test_name: {test_name}")
    yield
    print("\ntest down.")


_DESTRUCTIVE_LOCK = threading.Lock()
_STALE_AGENT_RE = re.compile(r"^(phase2|del)-[0-9a-f]{8}$")


@pytest.fixture(scope="session")
def cleanup_stale_temp_agents(api_factory):
    try:
        if api_factory.login.login():
            resp = api_factory.auth_client.get("/agents", params={"limit": 500})
            if resp.status_code == 200:
                items = (resp.json().get("data") or {}).get("affected_items") or []
                stale = [a for a in items if _STALE_AGENT_RE.match(a.get("name") or "")]
                for a in stale:
                    try:
                        api_factory.agent.delete_agent(a["id"])
                    except Exception:
                        pass
                if stale:
                    print(
                        "[cleanup] removed stale temp agent(s): "
                        + ", ".join(a.get("name", "?") for a in stale)
                    )
    except Exception as e:
        print(f"[cleanup] stale agent cleanup skipped: {e!r}")
    yield


@pytest.fixture(autouse=True)
def destructive_serializer(request):
    if request.node.get_closest_marker("destructive") is not None:
        request.getfixturevalue("cleanup_stale_temp_agents")
        with _DESTRUCTIVE_LOCK:
            yield
    else:
        yield


def _classify_failure(exc):
    if isinstance(exc, ApiRequestError):
        return "Infrastructure error (ApiRequestError — network/connection/timeout/server unreachable)"
    if isinstance(exc, IndexerError):
        return "Infrastructure error (IndexerError — Indexer connection/query failed)"
    if isinstance(exc, SshError):
        return "Infrastructure error (SshError — SSH connection/command failed)"
    if isinstance(exc, AssertionError):
        return "Assertion failed (AssertionError — expected does not match actual)"
    resp = Context.get("last_response")
    if isinstance(resp, dict):
        err = str(resp.get("error", ""))
        if any(k in err for k in (
            "timeout", "connection error", "ConnectionError",
            "ConnectTimeout", "NewConnectionError",
        )):
            return f"Infrastructure error (inferred: recent response error {err[:50]})"
    return f"Other error ({type(exc).__name__})"


def _attach_failure_diagnostics(item, call, report):
    exc = call.excinfo.value if getattr(call, "excinfo", None) is not None else None
    if exc is not None:
        category = _classify_failure(exc)
        summary = (
            f"phase: {report.when}\n"
            f"category: {category}\n"
            f"exception: {type(exc).__name__}: {exc}"
        )
    else:
        category = "Unknown (no exception object captured)"
        summary = f"phase: {report.when}\ncategory: {category}"
    allure.attach(summary, name="failure_category", attachment_type=allure.attachment_type.TEXT)

    req = Context.get("last_request")
    if req:
        allure.attach(
            json.dumps(req, ensure_ascii=False, indent=2, default=str),
            name="last_request", attachment_type=allure.attachment_type.JSON,
        )
    resp = Context.get("last_response")
    if resp:
        allure.attach(
            json.dumps(resp, ensure_ascii=False, indent=2, default=str),
            name="last_response", attachment_type=allure.attachment_type.JSON,
        )

    env_lines = [
        f"timestamp: {datetime.datetime.now().isoformat(timespec='seconds')}",
        f"python: {platform.python_version()}",
        f"nodeid: {item.nodeid}",
    ]
    try:
        from common.config import config as _cfg
        wazuh = (_cfg or {}).get("wazuh") or {}
        env_lines.append(f"wazuh_host: {wazuh.get('host')}")
        env_lines.append(f"wazuh_port: {wazuh.get('port')}")
    except Exception as e:
        env_lines.append(f"wazuh_host: <failed to read config {e!r}>")
    allure.attach("\n".join(env_lines), name="environment",
                  attachment_type=allure.attachment_type.TEXT)


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()

    if report.when == "call":
        if report.failed:
            print(f"test failed: {item.name}")
        elif report.passed:
            print(f"test passed: {item.name}")

    if report.failed:
        try:
            _attach_failure_diagnostics(item, call, report)
        except Exception as e:
            print(f"[conftest] attach failure diagnostics error: {e!r}")


def pytest_configure(config):
    for marker, desc in [
        ("smoke", "Smoke Test"),
        ("regression", "Regression Test"),
        ("scenario", "Scenario Test"),
        ("security", "Security Test"),
        ("api", "API Test"),
        ("datadriven", "Data-driven Test"),
        ("destructive", "Destructive Test (modifies/deletes environment data)"),
        ("slow", "Slow Test"),
    ]:
        config.addinivalue_line("markers", f"{marker}: {desc}")


def _alluredir(config):
    return getattr(config.option, "allure_report_dir", None)


@pytest.hookimpl(trylast=True)
def pytest_sessionstart(session):
    report_dir = _alluredir(session.config)
    if not report_dir:
        return
    rdir = Path(report_dir)
    rdir.mkdir(parents=True, exist_ok=True)

    categories = [
        {"name": "Infrastructure error",
         "matchedStatuses": ["failed", "broken"],
         "messageRegex": ".*(ApiRequestError|IndexerError|SshError).*"},
        {"name": "Assertion failed",
         "matchedStatuses": ["failed"],
         "messageRegex": ".*AssertionError.*"},
        {"name": "Framework/unknown error (Other)",
         "matchedStatuses": ["failed", "broken"]},
        {"name": "Skipped",
         "matchedStatuses": ["skipped"]},
    ]
    (rdir / "categories.json").write_text(
        json.dumps(categories, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    env = {
        "framework": "pytest-wazuh-manager",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "generated.at": datetime.datetime.now().isoformat(timespec="seconds"),
    }
    try:
        from common.config import config as _cfg
        w = (_cfg or {}).get("wazuh") or {}
        env["wazuh.host"] = str(w.get("host", ""))
        env["wazuh.port"] = str(w.get("port", ""))
        env["wazuh.verify_ssl"] = str(w.get("verify_ssl", ""))
    except Exception as e:
        env["wazuh.config"] = f"<read failed: {e!r}>"
    lines = [f"{k}={v}" for k, v in env.items()]
    (rdir / "environment.properties").write_text("\n".join(lines), encoding="utf-8")
