from __future__ import annotations

import time
import uuid

import allure
import pytest

from common.assert_util import AssertUtil
from common.config import config as _full_config
from core.base_test import BaseTest
from fixture.login_fixture import token
from fixture.indexer_fixture import indexer_client
from fixture.agent_fixture import agent_ssh

_AGENT = _full_config.get("agent") or {}
TARGET_ID = _AGENT.get("agent_id") or "001"
TARGET_NAME = _AGENT.get("agent_name") or "test-agent-01"
FIM_TIMEOUT = int(_AGENT.get("fim_timeout", 180))
POLL_INTERVAL = int(_AGENT.get("poll_interval", 10))

pytestmark = [pytest.mark.scenario]


def _affected(resp) -> list:
    return (resp.json().get("data") or {}).get("affected_items") or []


@allure.epic("Wazuh API Testing")
@allure.feature("Phase 2 - Business Modules")
@allure.story("Syscollector asset collection")
class TestSyscollector(BaseTest):

    @allure.title(f"Syscollector: Agent {TARGET_ID} OS info has been reported")
    def test_os_info_reported(self, api_factory, token):
        resp = api_factory.auth_client.get(f"/syscollector/{TARGET_ID}/os")
        AssertUtil.assert_status_code(resp, 200)
        items = _affected(resp)
        assert items, f"syscollector did not report OS info for agent {TARGET_ID}"
        os_item = items[0]
        assert os_item.get("os") or os_item.get("sysname"), \
            f"OS info is missing key fields: {list(os_item.keys())}"
        self.attach_text(
            f"hostname={os_item.get('hostname')} sysname={os_item.get('sysname')} "
            f"version={os_item.get('version')}",
            name="os_asset",
        )

    @allure.title(f"Syscollector: Agent {TARGET_ID} hardware info has been reported")
    def test_hardware_info_reported(self, api_factory, token):
        resp = api_factory.auth_client.get(f"/syscollector/{TARGET_ID}/hardware")
        AssertUtil.assert_status_code(resp, 200)
        items = _affected(resp)
        assert items, f"syscollector did not report hardware info for agent {TARGET_ID}"
        hw = items[0]
        assert hw.get("cpu") or hw.get("ram"), \
            f"hardware info is missing cpu/ram fields: {list(hw.keys())}"
        self.attach_text(
            f"cpu={hw.get('cpu')} ram={hw.get('ram')} board_serial={hw.get('board_serial')}",
            name="hardware_asset",
        )

    @allure.title(f"Syscollector: Agent {TARGET_ID} package inventory is queryable (total>0)")
    def test_packages_reported(self, api_factory, token):
        resp = api_factory.auth_client.get(
            f"/syscollector/{TARGET_ID}/packages", params={"limit": 5}
        )
        AssertUtil.assert_status_code(resp, 200)
        data = resp.json().get("data") or {}
        total = data.get("total_affected_items", 0)
        assert total > 0, f"agent {TARGET_ID} did not report any packages (total={total})"
        items = data.get("affected_items") or []
        assert items and items[0].get("name"), "package record is missing the name field"
        self.attach_text(
            f"total_packages={total} sample={items[0].get('name')}-{items[0].get('version')}",
            name="package_sample",
        )


@allure.epic("Wazuh API Testing")
@allure.feature("Phase 2 - Business Modules")
@allure.story("SCA security configuration assessment")
class TestSCA(BaseTest):

    @allure.title(f"SCA: Agent {TARGET_ID} has compliance policy scan results")
    def test_sca_policy_reported(self, api_factory, token):
        resp = api_factory.auth_client.get(f"/sca/{TARGET_ID}")
        AssertUtil.assert_status_code(resp, 200)
        items = _affected(resp)
        assert items, f"agent {TARGET_ID} has no SCA scan results"
        policy = items[0]
        assert policy.get("policy_id"), "SCA policy is missing policy_id"
        assert policy.get("name"), "SCA policy is missing name"
        self.attach_text(
            f"policy_id={policy.get('policy_id')} name={policy.get('name')} "
            f"score={policy.get('score')} pass={policy.get('pass')} "
            f"fail={policy.get('fail')} total={policy.get('total_checks')}",
            name="sca_policy",
        )

    @allure.title(f"SCA: Agent {TARGET_ID} compliance checks are queryable with pagination")
    def test_sca_checks_queryable(self, api_factory, token):
        with allure.step("First get the policy policy_id"):
            resp = api_factory.auth_client.get(f"/sca/{TARGET_ID}")
            AssertUtil.assert_status_code(resp, 200)
            items = _affected(resp)
            assert items, "no SCA policy; cannot query checks"
            policy_id = items[0]["policy_id"]

        with allure.step(f"Query checks for policy {policy_id} (limit=5)"):
            resp = api_factory.auth_client.get(
                f"/sca/{TARGET_ID}/checks/{policy_id}", params={"limit": 5}
            )
            AssertUtil.assert_status_code(resp, 200)
            checks = _affected(resp)
            assert checks, f"policy {policy_id} has no check data"
            assert checks[0].get("title"), "check is missing the title field"
            self.attach_text(
                f"returned={len(checks)} sample_id={checks[0].get('id')} "
                f"result={checks[0].get('result')}",
                name="sca_check_sample",
            )


@allure.epic("Wazuh API Testing")
@allure.feature("Phase 2 - Business Modules")
@allure.story("Logtest rule engine")
class TestLogtest(BaseTest):

    @allure.title("Logtest: sshd failed-login log is parsed and matches a rule (alert=True)")
    def test_logtest_matches_sshd_failed(self, api_factory, token):
        payload = {
            "log_format": "syslog",
            "location": "/var/log/secure",
            "event": "Aug  9 10:00:00 myhost sshd[2323]: "
                     "Failed password for root from 192.0.2.9 port 22 ssh2",
        }
        resp = api_factory.auth_client.put("/logtest", json=payload)
        AssertUtil.assert_status_code(resp, 200)
        data = resp.json().get("data") or {}
        assert data.get("codemsg") == 0, f"logtest returned a non-success codemsg: {data.get('codemsg')}"
        assert data.get("alert") is True, "logtest did not produce an alert; rule not matched"
        output = data.get("output") or {}
        rule = output.get("rule") or {}
        assert rule.get("description"), f"matched rule is missing description: {rule}"
        assert "authentication failed" in rule.get("description", "").lower() or \
            "sshd" in rule.get("description", "").lower(), \
            f"matched rule is unexpected: {rule.get('description')}"
        self.attach_text(
            f"rule_id={rule.get('id')} level={rule.get('level')} "
            f"description={rule.get('description')}",
            name="logtest_matched_rule",
        )


@allure.epic("Wazuh API Testing")
@allure.feature("Phase 2 - Business Modules")
@allure.story("FIM file integrity monitoring")
@pytest.mark.destructive
class TestFIME2E(BaseTest):

    @allure.title(f"FIM E2E: agent creates file -> syscheck scan -> Indexer matches added alert")
    def test_fim_file_added_e2e(self, api_factory, token, agent_ssh, indexer_client):
        if not agent_ssh:
            pytest.skip("Agent SSH credentials not configured; skipping FIM end-to-end")
        if not indexer_client:
            pytest.skip("Indexer connection not configured; cannot verify FIM alert")

        marker = f"fim-{uuid.uuid4().hex[:8]}"
        fpath = f"/etc/{marker}.txt"
        try:
            with allure.step(f"Create marker file {fpath} in the agent's monitored dir /etc"):
                code, out, err = agent_ssh.exec_sudo(
                    f"sh -c 'echo {marker} > {fpath}'"
                )
                assert code == 0, f"failed to create test file (exit={code}): {err or out}"

            with allure.step("Trigger a full syscheck scan (PUT /syscheck)"):
                scan_resp = api_factory.auth_client.put("/syscheck")
                AssertUtil.assert_status_code(scan_resp, 200)

            with allure.step(f"Poll Indexer until this FIM alert is matched (max {FIM_TIMEOUT}s)"):
                query = {
                    "bool": {
                        "must": [
                            {"match_phrase": {"agent.name": TARGET_NAME}},
                            {"range": {"timestamp": {"gte": "now-5m"}}},
                            {"match_phrase": {"rule.groups": "syscheck"}},
                        ]
                    }
                }
                deadline = time.time() + FIM_TIMEOUT
                hit = None
                last_resp = None
                last_indexer_error = None
                while time.time() < deadline:
                    try:
                        resp = indexer_client.get_alerts(size=50, query=query)
                        last_resp = resp
                    except Exception as e:
                        last_indexer_error = e
                        time.sleep(POLL_INTERVAL)
                        continue
                    if resp.status_code == 200:
                        hits = resp.json().get("hits", {}).get("hits", [])
                        for h in hits:
                            src = h.get("_source", {})
                            sc = src.get("syscheck") or {}
                            if marker in (sc.get("path") or "") or \
                                    marker in (src.get("full_log") or ""):
                                hit = src
                                break
                        if hit:
                            break
                    time.sleep(POLL_INTERVAL)
                if hit is None:
                    diag = [f"marker={marker}", f"fpath={fpath}"]
                    if last_indexer_error is not None:
                        diag.append(
                            f"last query error: {type(last_indexer_error).__name__}: "
                            f"{last_indexer_error!r}"
                        )
                    if last_resp is not None:
                        try:
                            fhits = last_resp.json().get("hits", {}).get("hits", [])
                        except Exception:
                            fhits = []
                        diag.append(
                            f"last query status={last_resp.status_code}, "
                            f"returned syscheck alert count={len(fhits)}"
                        )
                        for h in fhits[:5]:
                            src = h.get("_source", {})
                            sc = src.get("syscheck") or {}
                            diag.append(
                                f"  - {src.get('timestamp')} event={sc.get('event')} "
                                f"path={(sc.get('path') or '')!r}"
                            )
                    self.attach_text("\n".join(diag), name="fim_indexer_query_diagnostic")
                assert hit is not None, \
                    f"no syscheck alert containing marker={marker} found within {FIM_TIMEOUT}s"

            with allure.step("Assert alert is a FIM file-added event with integrity fields"):
                sc = hit.get("syscheck") or {}
                assert sc.get("event") == "added", \
                    f"FIM event type is not added: {sc.get('event')}"
                assert marker in (sc.get("path") or ""), \
                    f"alert path does not contain marker: {sc.get('path')}"
                assert sc.get("sha256_after"), "FIM alert is missing the sha256 integrity field"
                self.attach_text(
                    f"path={sc.get('path')} event={sc.get('event')} "
                    f"size={sc.get('size_after')} sha256={sc.get('sha256_after')} "
                    f"timestamp={hit.get('timestamp')}",
                    name="fim_alert",
                )
        finally:
            with allure.step("Cleanup: delete temp test file"):
                agent_ssh.exec_sudo(f"rm -f {fpath}")
