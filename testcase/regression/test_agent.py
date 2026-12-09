import pytest
import allure
from pathlib import Path

from core.base_test import BaseTest
from core.enums import HttpStatus
from common.yaml_util import YamlUtil
from common.assert_util import AssertUtil

BASE_DIR = Path(__file__).resolve().parent.parent.parent
agent_data = YamlUtil.load_yaml(str(BASE_DIR / "data" / "agent" / "agent.yml"))


@allure.epic("Wazuh API test")
@allure.feature("Agent management")
class TestAgent(BaseTest):

    @allure.story("Search Agent")
    @allure.title("Agent list data-driven: {case[title]}")
    @pytest.mark.regression
    @pytest.mark.parametrize(
        "case",
        YamlUtil.mark_cases(agent_data["get_agents"], pytest.mark.smoke,
                            "Get agent list with default params"))
    def test_get_agents(self, agent_api, case):
        with allure.step("Execute request"):
            response = agent_api.get_agents(case.get("params", {}))

        with allure.step("Validate status code"):
            AssertUtil.assert_status_code(response, case["status"])

        if case["status"] == HttpStatus.OK:
            with allure.step("Validate response structure (soft assert collects all mismatches)"):
                soft = self.soft_assert()
                body = response.json()
                soft.equal(body.get("data", {}).get("total_affected_items") is not None, True,
                           "total_affected_items field exists")
                soft.check("affected_items" in body.get("data", {}), "affected_items field exists")

                limit = case.get("params", {}).get("limit")
                if limit and limit > 0:
                    actual = len(body["data"]["affected_items"])
                    soft.check(actual <= limit,
                               f"Returned count {actual} should not exceed limit={limit}")
                soft.assert_all()

    @allure.story("Query Agent")
    @allure.title("Agent detail data-driven: {case[title]}")
    @pytest.mark.regression
    @pytest.mark.parametrize("case", agent_data["get_agent_by_id"], ids=lambda x: x["title"])
    def test_get_agent_by_id(self, agent_api, case):
        with allure.step(f"Request agent: {case['agent_id']}"):
            response = agent_api.get_agent_by_id(case["agent_id"])

        with allure.step("Validate status code"):
            AssertUtil.assert_status_code(response, case["status"])

        if case["status"] == HttpStatus.OK:
            with allure.step("Validate result matches expectation"):
                items = response.json().get("data", {}).get("affected_items", []) or []
                if case.get("expect_found"):
                    assert items, f"expected agent {case['agent_id']} to exist"
                    assert str(items[0]["id"]) == case["agent_id"], \
                        f"Agent ID mismatch, expected {case['agent_id']}, got {items[0]['id']}"
                else:
                    assert not items, \
                        f"expected agent {case['agent_id']} to be absent, got {items}"

    @allure.story("Delete Agent")
    @allure.title("Agent delete edge path: {case[title]}")
    @pytest.mark.regression
    @pytest.mark.parametrize("case", agent_data["delete_agent"], ids=lambda x: x["title"])
    def test_delete_agent_edge(self, agent_api, case):
        with allure.step(f"Delete agent: {case['agent_id']}"):
            response = agent_api.delete_agent(case["agent_id"])

        with allure.step("Validate status code"):
            AssertUtil.assert_status_code(response, case["status"])

        if case["status"] == HttpStatus.OK:
            with allure.step("Non-existent agent deletes nothing"):
                body = response.json().get("data", {})
                assert body.get("total_affected_items") == 0, \
                    f"expected 0 affected, got {body.get('total_affected_items')}"

    @allure.story("Query Agent")
    @allure.title("Agent status summary: total matches list")
    @pytest.mark.regression
    def test_agents_status_consistency(self, agent_api):
        with allure.step("Get list total (excluding manager node 000)"):
            list_resp = agent_api.get_agents()
            items = list_resp.json()["data"].get("affected_items", []) or []
            list_total = sum(1 for a in items if a.get("id") != "000")

        with allure.step("Get status summary"):
            status_resp = agent_api.get_agents_status()
            AssertUtil.assert_status_code(status_resp, HttpStatus.OK)
            raw = status_resp.json()["data"]
            status_data = raw.get("connection", raw)

        with allure.step("Soft assert: each status field is a non-negative integer and sum equals list total"):
            soft = self.soft_assert()
            counted = 0
            for key in ("active", "pending", "never_connected", "disconnected"):
                if key in status_data:
                    soft.check(isinstance(status_data[key], int) and status_data[key] >= 0,
                               f"Status {key}={status_data[key]} should be a non-negative integer")
                    counted += status_data[key]
            soft.equal(counted, list_total,
                       f"Sum of all statuses {counted} matches list total {list_total}")
            soft.assert_all()
