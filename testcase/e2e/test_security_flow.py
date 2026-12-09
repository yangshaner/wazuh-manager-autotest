import pytest
import allure

from core.base_test import BaseTest
from core.enums import HttpStatus
from common.assert_util import AssertUtil

PROTECTED_ENDPOINTS = [
    "/agents",
    "/manager/status",
    "/rules",
    "/decoders",
    "/cluster/status",
]


@allure.epic("Wazuh API Testing")
@allure.feature("Business Scenario")
@allure.story("Auth Closed Loop")
class TestSecurityFlow(BaseTest):

    @allure.title("Scenario: all rejected when unauthorized -> all allowed after login")
    @pytest.mark.scenario
    @pytest.mark.security
    def test_auth_gate_flow(self, api_factory, login_api):
        anonymous = api_factory.anonymous_client
        authed = api_factory.auth_client

        with allure.step("Step 1: anonymous access to 5 core endpoints all return 401"):
            for endpoint in PROTECTED_ENDPOINTS:
                resp = anonymous.get(endpoint)
                AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)

        with allure.step("Step 2: forged token access all return 401"):
            for endpoint in PROTECTED_ENDPOINTS:
                resp = anonymous.get(endpoint, headers={"Authorization": "Bearer forged.token"})
                AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)

        with allure.step("Step 3: login succeeds, shared client holds valid token"):
            assert login_api.login() is True

        with allure.step("Step 4: the same 5 endpoints all return 200"):
            failed = []
            for endpoint in PROTECTED_ENDPOINTS:
                resp = authed.get(endpoint)
                if resp.status_code != HttpStatus.OK:
                    failed.append(f"{endpoint} -> {resp.status_code}")
            assert not failed, "Some endpoints still inaccessible after login: " + "; ".join(failed)
