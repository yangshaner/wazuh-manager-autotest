import allure
import pytest

from core.base_test import BaseTest
from core.enums import HttpStatus
from common.assert_util import AssertUtil


@allure.epic("Wazuh API Testing")
@allure.feature("Smoke Test")
class TestSmoke(BaseTest):

    @allure.title("SMOKE-01: core read-only endpoint chain all available")
    @pytest.mark.smoke
    def test_core_readonly_chain(self, token, manager_api, agent_api, rule_api, decoder_api, cluster_api):
        with self.step("Authenticated and token non-empty"):
            assert token is not None and len(token) > 0

        with self.step("At least 1 manager daemon is running"):
            resp = manager_api.get_status()
            AssertUtil.assert_status_code(resp, HttpStatus.OK)
            components = AssertUtil.assert_components_status(resp, min_running=1)
            self.attach_text(f"running components: {[k for k, v in components.items() if v == 'running']}")

        with self.step("Agent list is queryable"):
            resp = agent_api.get_agents({"limit": 1})
            AssertUtil.assert_status_code(resp, HttpStatus.OK)

        with self.step("Rule list is queryable"):
            resp = rule_api.get_rules({"limit": 1})
            AssertUtil.assert_status_code(resp, HttpStatus.OK)

        with self.step("Decoder list is queryable"):
            resp = decoder_api.get_decoders({"limit": 1})
            AssertUtil.assert_status_code(resp, HttpStatus.OK)

        with self.step("Cluster status is queryable (standalone/cluster mode both ok)"):
            resp = cluster_api.get_status()
            AssertUtil.assert_status_code(resp, HttpStatus.OK)
            enabled = resp.json()["data"]["enabled"]
            assert enabled in ("yes", "no"), f"cluster enabled field value is invalid: {enabled}"
