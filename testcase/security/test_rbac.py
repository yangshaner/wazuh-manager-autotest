import allure
import pytest

from core.base_test import BaseTest
from core.enums import HttpStatus
from common.assert_util import AssertUtil

ADMIN_ONLY_ENDPOINTS = [
    {"title": "Agent Detail", "method": "GET", "endpoint": "/agents/000", "params": {}},
    {"title": "Manager Status", "method": "GET", "endpoint": "/manager/status", "params": {}},
    {"title": "Manager Configuration", "method": "GET", "endpoint": "/manager/configuration", "params": {}},
    {"title": "Rule List", "method": "GET", "endpoint": "/rules", "params": {}},
    {"title": "Cluster Status", "method": "GET", "endpoint": "/cluster/status", "params": {}},
]


@allure.epic("Wazuh API Testing")
@allure.feature("Advanced Security Testing")
@allure.story("RBAC Privilege Escalation")
class TestRBAC(BaseTest):

    @allure.title("RBAC: low-priv user accessing admin endpoint should return 403 — {case[title]}")
    @pytest.mark.security
    @pytest.mark.parametrize("case", ADMIN_ONLY_ENDPOINTS, ids=lambda c: c["title"])
    def test_low_priv_access_denied(self, low_priv_client, low_priv_token, case):
        if not low_priv_token:
            pytest.skip("No usable low-priv account configured, skip RBAC test")

        resp = low_priv_client.request(case["method"], case["endpoint"], params=case["params"])
        assert resp.status_code != HttpStatus.OK, \
            f"Low-priv user accessed admin endpoint {case['method']} {case['endpoint']} — privilege escalation vulnerability!"
        assert resp.status_code in (HttpStatus.FORBIDDEN, HttpStatus.UNAUTHORIZED, HttpStatus.NOT_FOUND), \
            f"Low-priv access returned {resp.status_code}, expected 403/401/404"

    @allure.title("RBAC: low-priv user cannot perform agent delete")
    @pytest.mark.security
    def test_low_priv_cannot_delete(self, low_priv_client, low_priv_token):
        if not low_priv_token:
            pytest.skip("No usable low-priv account configured, skip RBAC test")

        resp = low_priv_client.delete("/agents/999")
        assert resp.status_code != HttpStatus.OK, \
            "Low-priv user can perform delete — serious privilege escalation vulnerability!"

    @allure.title("RBAC: admin and low-priv user should get different results on the same endpoint")
    @pytest.mark.security
    def test_role_visibility_difference(self, api_factory, token, low_priv_client, low_priv_token):
        if not low_priv_token:
            pytest.skip("No usable low-priv account configured, skip RBAC test")

        with allure.step("Admin accessing /manager/status should succeed"):
            admin_resp = api_factory.auth_client.get("/manager/status")
            AssertUtil.assert_status_code(admin_resp, HttpStatus.OK)

        with allure.step("Low-priv user accessing /manager/status should be rejected"):
            low_resp = low_priv_client.get("/manager/status")
            assert low_resp.status_code != HttpStatus.OK, \
                "Low-priv user sees same data as admin — RBAC not enforced"
