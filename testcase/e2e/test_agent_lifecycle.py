import pytest
import allure

from core.base_test import BaseTest
from core.enums import HttpStatus
from core.model.context import Context
from common.assert_util import AssertUtil


@allure.epic("Wazuh API Testing")
@allure.feature("Business Scenario")
@allure.story("Agent lifecycle read-only chain")
class TestAgentLifecycleScenario(BaseTest):

    @allure.title("Scenario: complete read-only chain from login to agent data consistency")
    @pytest.mark.scenario
    def test_agent_lifecycle_readonly_chain(self, login_api, manager_api, agent_api, cluster_api):
        soft = self.soft_assert()

        with allure.step("Step 1: login to get token"):
            assert login_api.login(), "Login failed"

        with allure.step("Step 2: cluster status is queryable"):
            resp = cluster_api.get_status()
            AssertUtil.assert_status_code(resp, HttpStatus.OK)
            cluster_enabled = resp.json()["data"]["enabled"]
            soft.check(cluster_enabled in ("yes", "no"), f"cluster enabled is valid: {cluster_enabled}")

        with allure.step("Step 3: manager daemons running"):
            resp = manager_api.get_status()
            AssertUtil.assert_status_code(resp, HttpStatus.OK)
            components = AssertUtil.assert_components_status(resp, min_running=1)

        with allure.step("Step 4: agent list total matches status summary"):
            agents_resp = agent_api.get_agents()
            AssertUtil.assert_status_code(agents_resp, HttpStatus.OK)
            agents_data = agents_resp.json()["data"]
            agent_items = agents_data.get("affected_items", []) or []
            list_total = sum(1 for a in agent_items if a.get("id") != "000")

            status_resp = agent_api.get_agents_status()
            AssertUtil.assert_status_code(status_resp, HttpStatus.OK)
            raw_status = status_resp.json()["data"]
            status_data = raw_status.get("connection", raw_status)

            soft.equal(status_data.get("total"), list_total,
                       f"Status summary total={status_data.get('total')} matches list total {list_total}")

        with allure.step("Step 5: if agents exist, first agent detail ID matches list"):
            items = agents_data.get("affected_items", [])
            if items:
                first_id = items[0]["id"]
                detail_resp = agent_api.get_agent_by_id(first_id)
                AssertUtil.assert_status_code(detail_resp, HttpStatus.OK)
                detail_items = detail_resp.json()["data"].get("affected_items", []) or []
                assert detail_items, f"agent {first_id} detail missing"
                detail_id = detail_items[0]["id"]
                soft.equal(str(detail_id), str(first_id),
                           f"Detail ID {detail_id} matches first list item {first_id}")
                self.attach_text(
                    f"agent={first_id}, status={detail_items[0].get('status')}",
                    name="First Agent",
                )
            else:
                self.logger.info("No agent in environment, skip detail consistency validation")

        with allure.step("Step 6: token remains valid throughout the chain"):
            token = Context.get("token")
            soft.not_none(token, "Token")
            soft.check(len(token or "") > 0, "Token is non-empty")

        with allure.step("Aggregate soft assert results"):
            self.attach_text("\n".join(soft.errors) if soft.errors else "all consistency checks passed",
                             name="Consistency Result")
            soft.assert_all()
