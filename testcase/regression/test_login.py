import pytest
import allure
from pathlib import Path

from core.base_test import BaseTest
from core.model.context import Context
from common.yaml_util import YamlUtil

BASE_DIR = Path(__file__).resolve().parent.parent.parent
login_data = YamlUtil.load_yaml(str(BASE_DIR / "data" / "login" / "login.yml"))


@allure.epic("Wazuh API Testing")
@allure.feature("Authentication Module")
class TestLogin(BaseTest):

    @allure.story("Login Functionality")
    @allure.title("Normal login test")
    @pytest.mark.smoke
    @pytest.mark.regression
    def test_login_success(self, login_api):
        with allure.step("Execute login"):
            success = login_api.login()

        with allure.step("Verify login success"):
            assert success is True
            token = login_api.get_token()
            assert token is not None and len(token) > 0

        with allure.step("Verify token saved to context"):
            assert Context.get("token") == token

    @allure.story("Token Contract")
    @allure.title("Token is a JWT three-segment structure")
    @pytest.mark.regression
    def test_token_jwt_format(self, login_api):
        login_api.login()
        token = login_api.get_token()
        parts = token.split(".")
        assert len(parts) == 3, f"JWT should be header.payload.signature (3 segments), got {len(parts)}"

    @allure.story("Login Functionality")
    @allure.title("All negative credential logins fail: {case[title]}")
    @pytest.mark.regression
    @pytest.mark.security
    @pytest.mark.parametrize("case", login_data["negative_login"], ids=lambda x: x["title"])
    def test_login_negative_cases(self, api_factory, case):
        from api.login_api import LoginApi
        login = LoginApi(api_factory.auth_client, api_factory.config)

        with allure.step(f"Attempt login: {case['title']}"):
            success = login.login(case["username"], case["password"])

        with allure.step("Verify login rejected"):
            assert success is False

    @allure.story("Token Management")
    @allure.title("Repeated logins all yield valid tokens")
    @pytest.mark.regression
    def test_login_twice_token_valid(self, login_api):
        with allure.step("Two logins"):
            assert login_api.login() is True
            token1 = login_api.get_token()
            assert login_api.login() is True
            token2 = login_api.get_token()

        with allure.step("Both tokens are non-empty and structurally valid"):
            assert token1 and token2
            assert len(token1.split(".")) == 3
            assert len(token2.split(".")) == 3
