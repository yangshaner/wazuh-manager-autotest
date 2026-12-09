import pytest
import allure

from core.base_test import BaseTest
from core.enums import HttpStatus
from common.assert_util import AssertUtil
from common.response_util import ResponseUtil


@allure.epic("Wazuh API Testing")
@allure.feature("Manager Management")
class TestManager(BaseTest):

    @allure.story("Manager Status")
    @allure.title("Get manager status: daemons running normally")
    @pytest.mark.smoke
    @pytest.mark.regression
    def test_manager_status(self, manager_api):
        with allure.step("Execute request"):
            response = manager_api.get_status()
            AssertUtil.assert_wazuh_response(response, HttpStatus.OK)

        with allure.step("Validate component status"):
            components = AssertUtil.assert_components_status(response, min_running=1)
            running = [k for k, v in components.items() if v == "running"]
            stopped = [k for k, v in components.items() if v == "stopped"]
            self.attach_text(f"running: {len(running)}, stopped: {len(stopped)}",
                             name="components status")

        with allure.step("Validate affected_items count"):
            assert ResponseUtil.get_total_affected(response) > 0

    @allure.story("Manager Info")
    @allure.title("Get manager info: version and type fields complete")
    @pytest.mark.regression
    def test_manager_info(self, manager_api):
        response = manager_api.get_info()
        AssertUtil.assert_status_code(response, HttpStatus.OK)

        item = ResponseUtil.get_first_item(response)
        assert item is not None, "No manager info returned"

        for field in ("version", "type"):
            assert field in item, f"Missing info field: {field}"

        self.attach_text(
            f"version: {item.get('version')}\ntype: {item.get('type')}",
            name="Manager Info",
        )

    @allure.story("Manager Logs")
    @allure.title("Manager log pagination query limit=5")
    @pytest.mark.regression
    def test_manager_logs(self, manager_api):
        response = manager_api.get_logs({"limit": 5})
        AssertUtil.assert_status_code(response, HttpStatus.OK)
        data = response.json()["data"]
        assert isinstance(data.get("affected_items"), list)
        assert len(data["affected_items"]) <= 5

    @allure.story("Manager Performance")
    @allure.title("Manager status endpoint responds within 3 seconds")
    @pytest.mark.slow
    @pytest.mark.regression
    def test_manager_status_response_time(self, manager_api):
        response = manager_api.get_status()
        AssertUtil.assert_status_code(response, HttpStatus.OK)
        elapsed_ms = response._response.elapsed.total_seconds() * 1000
        self.logger.info(f"/manager/status elapsed: {elapsed_ms:.0f}ms")
        assert elapsed_ms < 3000, f"Elapsed {elapsed_ms:.0f}ms exceeds 3000ms threshold"
