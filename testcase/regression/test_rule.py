import pytest
import allure
from pathlib import Path

from core.base_test import BaseTest
from core.enums import HttpStatus
from common.yaml_util import YamlUtil
from common.assert_util import AssertUtil
from common.response_util import ResponseUtil

BASE_DIR = Path(__file__).resolve().parent.parent.parent
rule_data = YamlUtil.load_yaml(str(BASE_DIR / "data" / "rule" / "rule.yml"))


@allure.epic("Wazuh API Testing")
@allure.feature("Rule Management")
class TestRule(BaseTest):

    @allure.story("Query Rules")
    @allure.title("Rule list data-driven: {case[title]}")
    @pytest.mark.regression
    @pytest.mark.parametrize(
        "case",
        YamlUtil.mark_cases(rule_data["get_rules"], pytest.mark.smoke,
                            "Get rule list with default params"))
    def test_get_rules(self, rule_api, case):
        response = rule_api.get_rules(case.get("params", {}))
        AssertUtil.assert_status_code(response, case["status"])

        if case["status"] == HttpStatus.OK:
            data = response.json()["data"]
            assert "affected_items" in data and "total_affected_items" in data

    @allure.story("Query Rules")
    @allure.title("Rule detail invalid ID: {case[title]}")
    @pytest.mark.regression
    @pytest.mark.parametrize("case", rule_data["get_rule_by_id"], ids=lambda x: x["title"])
    def test_get_rule_by_invalid_id(self, rule_api, case):
        response = rule_api.get_rule_by_id(case["rule_id"])
        AssertUtil.assert_status_code(response, case["status"])

    @allure.story("Query Rules")
    @allure.title("Dynamically get first rule and validate detail field completeness")
    @pytest.mark.regression
    def test_rule_detail_dynamic(self, rule_api):
        with allure.step("Get first rule from list"):
            list_resp = rule_api.get_rules({"limit": 1})
            AssertUtil.assert_status_code(list_resp, HttpStatus.OK)
            first = ResponseUtil.get_first_item(list_resp)
            assert first is not None, "No rules in environment, cannot validate detail"
            rule_id = first["id"]

        with allure.step(f"Query rule {rule_id} detail"):
            detail_resp = rule_api.get_rule_by_id(rule_id)
            AssertUtil.assert_status_code(detail_resp, HttpStatus.OK)
            detail = ResponseUtil.get_first_item(detail_resp)

        with allure.step("Soft assert: detail key fields complete and ID matches"):
            soft = self.soft_assert()
            soft.equal(detail.get("id"), rule_id, "Rule ID matches")
            for field in ("level", "description"):
                soft.check(field in detail, f"Field {field} exists")
            soft.assert_all()

    @allure.story("Query Rules")
    @allure.title("Rule group list is queryable")
    @pytest.mark.regression
    def test_rule_groups(self, rule_api):
        response = rule_api.get_rule_groups()
        AssertUtil.assert_status_code(response, HttpStatus.OK)
        AssertUtil.assert_response_schema(response, ["data"])
