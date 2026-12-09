import allure
import pytest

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
@allure.feature("Security Test")
class TestSecurity(BaseTest):

    @allure.title("SEC-01: no token accessing protected endpoints all return 401")
    @pytest.mark.security
    @pytest.mark.parametrize("endpoint", PROTECTED_ENDPOINTS)
    def test_access_without_token(self, api_factory, endpoint):
        client = api_factory.anonymous_client
        resp = client.get(endpoint)
        AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)
        assert "detail" in resp.json(), "401 response missing detail error description"

    @allure.title("SEC-02: forged token accessing protected endpoints returns 401")
    @pytest.mark.security
    @pytest.mark.parametrize("endpoint", PROTECTED_ENDPOINTS)
    def test_access_with_forged_token(self, api_factory, endpoint):
        client = api_factory.anonymous_client
        resp = client.get(endpoint, headers={"Authorization": "Bearer forged.invalid.token"})
        AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)

    @allure.title("SEC-03: malformed Authorization header returns 401")
    @pytest.mark.security
    def test_access_with_malformed_auth_header(self, api_factory):
        client = api_factory.anonymous_client
        resp = client.get("/agents", headers={"Authorization": "NotBearer xxxxx"})
        AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)

    @allure.title("SEC-04: login endpoint without any credentials returns 401")
    @pytest.mark.security
    def test_login_without_credentials(self, api_factory):
        client = api_factory.anonymous_client
        resp = client.get("/security/user/authenticate?raw=true")
        AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)
