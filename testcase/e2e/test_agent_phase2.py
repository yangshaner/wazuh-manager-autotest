from __future__ import annotations

import time
import uuid

import allure
import pytest

from common.assert_util import AssertUtil
from core.base_test import BaseTest
from common.config import config as _full_config

from fixture.login_fixture import agent_api
from fixture.indexer_fixture import indexer_client
from fixture.agent_fixture import agent_ssh

_AGENT = _full_config.get("agent") or {}
TARGET_ID = _AGENT.get("agent_id") or "001"
TARGET_NAME = _AGENT.get("agent_name") or "test-agent-01"
DISCONNECT_TIMEOUT = int(_AGENT.get("disconnect_timeout", 240))
CONNECT_TIMEOUT = int(_AGENT.get("connect_timeout", 180))
EVENT_TIMEOUT = int(_AGENT.get("event_timeout", 120))
POLL_INTERVAL = int(_AGENT.get("poll_interval", 10))

pytestmark = [pytest.mark.scenario, pytest.mark.destructive]


def _indexer_failure_diag(indexer_client, agent_name, marker, last_error):
    lines = [f"marker={marker}", f"agent_name={agent_name}"]
    if last_error is not None:
        lines.append(
            f"last query error during polling: {type(last_error).__name__}: {last_error!r}"
        )
    try:
        q = {"bool": {"must": [
            {"match_phrase": {"agent.name": agent_name}},
            {"range": {"timestamp": {"gte": "now-5m"}}},
        ]}}
        r = indexer_client.get_alerts(size=5, query=q)
        hits = r.json().get("hits", {}).get("hits", [])
        lines.append(
            f"alerts for this agent in the last 5 min (first 5): {len(hits)} (status={r.status_code})"
        )
        for h in hits[:3]:
            src = h.get("_source", {})
            rule_desc = ((src.get("rule") or {}).get("description")) or ""
            lines.append(
                f"  - {src.get('timestamp')} rule={rule_desc!r} "
                f"full_log={(src.get('full_log') or '')[:80]!r}"
            )
    except Exception as e:  # noqa: BLE001
        lines.append(f"diagnostic query failed: {type(e).__name__}: {e!r}")
    return "\n".join(lines)


class TestAgentPhase2(BaseTest):

    @staticmethod
    def _current_status(agent_api, agent_id: str):
        item = agent_api.get_agent_dict(agent_id)
        return item.get("status") if item else None

    def _wait_for_status(self, agent_api, agent_id: str, expected: str,
                         timeout: int) -> bool:
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = self._current_status(agent_api, agent_id)
            self.logger.info(
                "agent %s status=%s (waiting for %s)", agent_id, last, expected
            )
            if last == expected:
                return True
            time.sleep(POLL_INTERVAL)
        self.attach_text(
            f"timeout waiting status={expected}; last={last}",
            name=f"poll_{agent_id}",
        )
        return False

    @staticmethod
    def _unique_name(prefix: str = "phase2") -> str:
        return f"{prefix}-{uuid.uuid4().hex[:8]}"

    @allure.epic("Wazuh API Testing")
    @allure.feature("Phase 2 - Agent Management")
    @allure.story("Agent registration")
    @allure.title("Register a temp agent: returns id+key, visible in list, status never_connected, cleaned up after")
    def test_register_agent(self, agent_api):
        name = self._unique_name()
        with allure.step(f"POST /agents register (name={name}, no IP to avoid conflicts)"):
            resp = agent_api.register_agent(name=name)
        AssertUtil.assert_status_code(resp, 200)
        data = resp.json()["data"]
        assert data.get("id"), "registration response is missing agent id"
        assert data.get("key"), "registration response is missing agent key"
        agent_id = data["id"]
        self.attach_text(f"id={agent_id} name={name}", name="registration_result")

        try:
            with allure.step("Queryable after registration, status is never_connected"):
                item = agent_api.get_agent_dict(agent_id)
                assert item is not None, f"newly registered agent {agent_id} not found"
                assert item["name"] == name
                assert item["status"] == "never_connected", \
                    f"newly registered agent status should be never_connected, got {item['status']}"
        finally:
            with allure.step("Cleanup: delete temp agent"):
                agent_api.delete_agent(agent_id, older_than="0s")

    @allure.epic("Wazuh API Testing")
    @allure.feature("Phase 2 - Agent Management")
    @allure.story("Agent online status")
    @allure.title(f"Target agent online: id={TARGET_ID} exists and status is active")
    def test_target_agent_active(self, agent_api):
        with allure.step(f"Query target agent {TARGET_ID}"):
            item = agent_api.get_agent_dict(TARGET_ID)
        assert item is not None, f"target agent {TARGET_ID} does not exist; register it on the Manager first"
        assert item.get("status") == "active", \
            f"target agent status should be active, got {item.get('status')}"
        if TARGET_NAME:
            assert item.get("name") == TARGET_NAME, \
                f"agent name mismatch: expected {TARGET_NAME}, got {item.get('name')}"
        self.attach_text(
            f"id={item.get('id')} name={item.get('name')} "
            f"ip={item.get('ip')} status={item.get('status')}",
            name="target_agent",
        )

    @allure.epic("Wazuh API Testing")
    @allure.feature("Phase 2 - Agent Management")
    @allure.story("Agent deletion")
    @allure.title("Agent deletion lifecycle: register -> exists -> delete -> confirmed gone")
    def test_agent_delete_lifecycle(self, agent_api):
        name = self._unique_name("del")
        with allure.step(f"Register temp agent {name}"):
            resp = agent_api.register_agent(name=name)
            AssertUtil.assert_status_code(resp, 200)
            agent_id = resp.json()["data"]["id"]

        try:
            with allure.step("Confirm registration succeeded (queryable)"):
                assert agent_api.get_agent_dict(agent_id) is not None

            with allure.step(f"DELETE agent {agent_id} (older_than=0s)"):
                del_resp = agent_api.delete_agent(agent_id, older_than="0s")
                AssertUtil.assert_status_code(del_resp, 200)
                body = del_resp.json().get("data", {})
                assert agent_id in (body.get("affected_items") or []), \
                    f"deletion did not take effect: {body}"

            with allure.step("Confirm deleted: query returns empty list"):
                assert agent_api.get_agent_dict(agent_id) is None, \
                    f"agent {agent_id} still exists after deletion"
        finally:
            agent_api.delete_agent(agent_id, older_than="0s")

    @allure.epic("Wazuh API Testing")
    @allure.feature("Phase 2 - Agent Management")
    @allure.story("Agent online/offline toggle")
    @allure.title("SSH start/stop wazuh-agent: active -> disconnected -> active")
    def test_agent_online_offline_toggle(self, agent_api, agent_ssh):
        if not agent_ssh:
            pytest.skip("Agent SSH credentials not configured (config.agent.ssh_*); skipping online/offline toggle")

        with allure.step("Precondition: target agent is currently active"):
            assert self._current_status(agent_api, TARGET_ID) == "active", \
                "target agent initial status is not active; cannot run toggle test"

        service_restored = False
        try:
            with allure.step("Stop wazuh-agent service"):
                code, out, err = agent_ssh.exec_sudo("systemctl stop wazuh-agent")
                assert code == 0, f"failed to stop service (exit={code}): {err or out}"

            with allure.step(f"Poll until status becomes disconnected (max {DISCONNECT_TIMEOUT}s)"):
                assert self._wait_for_status(
                    agent_api, TARGET_ID, "disconnected", DISCONNECT_TIMEOUT
                ), "agent did not become disconnected within the expected time after stopping"

            with allure.step("Start wazuh-agent service"):
                code, out, err = agent_ssh.exec_sudo("systemctl start wazuh-agent")
                assert code == 0, f"failed to start service (exit={code}): {err or out}"
                service_restored = True

            with allure.step(f"Poll until status returns to active (max {CONNECT_TIMEOUT}s)"):
                assert self._wait_for_status(
                    agent_api, TARGET_ID, "active", CONNECT_TIMEOUT
                ), "agent did not return to active within the expected time after starting"
        finally:
            if not service_restored:
                agent_ssh.exec_sudo("systemctl start wazuh-agent")

    @allure.epic("Wazuh API Testing")
    @allure.feature("Phase 2 - Security Events")
    @allure.story("Log to alert end-to-end")
    @allure.title("Agent generates SSH failed-login log -> alert raised -> queryable in Indexer")
    def test_security_event_e2e(self, indexer_client, agent_ssh):
        if not agent_ssh:
            pytest.skip("Agent SSH credentials not configured; skipping event end-to-end")
        if not indexer_client:
            pytest.skip(
                "Indexer connection not configured (config.indexer.*); "
                "cannot verify alert generation. Configure per docs/manual_setup.md and retry"
            )

        marker = f"e2e-{uuid.uuid4().hex[:8]}"
        log_msg = (
            f"Failed password for invalid user {marker} "
            f"from 192.0.2.1 port 54321 ssh2"
        )
        with allure.step(f"Generate a rule-triggering log on the agent (marker={marker})"):
            code, out, err = agent_ssh.exec_sudo(
                f"logger -p auth.warning -t sshd \"{log_msg}\""
            )
            assert code == 0, f"failed to write test log (exit={code}): {err or out}"

        with allure.step(f"Poll Indexer until the alert is found (max {EVENT_TIMEOUT}s)"):
            deadline = time.time() + EVENT_TIMEOUT
            hit = None
            last_indexer_error = None
            while time.time() < deadline:
                try:
                    hit = indexer_client.find_alert_by_marker(
                        TARGET_NAME, marker, since_minutes=5
                    )
                except Exception as e:
                    last_indexer_error = e
                    self.logger.warning("indexer query error: %r", e)
                if hit:
                    rule_desc = (hit.get("rule") or {}).get("description") or ""
                    agent_name = (hit.get("agent") or {}).get("name") or ""
                    self.attach_text(
                        f"rule={rule_desc} agent={agent_name} "
                        f"timestamp={hit.get('timestamp')}",
                        name="matched_alert",
                    )
                    break
                time.sleep(POLL_INTERVAL)
            if hit is None:
                self.attach_text(
                    _indexer_failure_diag(
                        indexer_client, TARGET_NAME, marker, last_indexer_error
                    ),
                    name="indexer_query_diagnostic",
                )
            assert hit is not None, (
                f"no alert containing marker={marker} found within {EVENT_TIMEOUT}s"
            )
