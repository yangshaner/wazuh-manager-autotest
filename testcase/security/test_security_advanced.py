import time
from pathlib import Path

import allure
import pytest

from core.base_test import BaseTest
from core.enums import HttpStatus
from core.security_utils import JWTTamperer, TLSProbe
from common.assert_util import AssertUtil
from common.yaml_util import YamlUtil

BASE_DIR = Path(__file__).resolve().parent.parent.parent
INJECTION_CASES = YamlUtil.load_yaml(str(BASE_DIR / "data" / "security" / "injection_cases.yml"))["cases"]


@allure.epic("Wazuh API Testing")
@allure.feature("Advanced Security Testing")
class TestSecurityAdvanced(BaseTest):

    @allure.story("JWT Auth Security")
    @allure.title("JWT: forged signature should return 401")
    @pytest.mark.security
    def test_jwt_forged_signature(self, api_factory, token):
        tampered = JWTTamperer(token).forge_signature()
        resp = api_factory.anonymous_client.get(
            "/agents", headers={"Authorization": f"Bearer {tampered}"}
        )
        AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)

    @allure.story("JWT Auth Security")
    @allure.title("JWT: alg:none attack should return 401")
    @pytest.mark.security
    def test_jwt_alg_none(self, api_factory, token):
        tampered = JWTTamperer(token).alg_none()
        resp = api_factory.anonymous_client.get(
            "/agents", headers={"Authorization": f"Bearer {tampered}"}
        )
        AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)

    @allure.story("JWT Auth Security")
    @allure.title("JWT: tampered payload (sub) should return 401")
    @pytest.mark.security
    def test_jwt_tamper_payload(self, api_factory, token):
        tampered = JWTTamperer(token).tamper_payload("sub", "admin")
        resp = api_factory.anonymous_client.get(
            "/agents", headers={"Authorization": f"Bearer {tampered}"}
        )
        AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)

    @allure.story("JWT Auth Security")
    @allure.title("JWT: truncated signature should return 401")
    @pytest.mark.security
    def test_jwt_truncated(self, api_factory, token):
        tampered = JWTTamperer(token).truncated()
        resp = api_factory.anonymous_client.get(
            "/agents", headers={"Authorization": f"Bearer {tampered}"}
        )
        AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)

    @allure.story("JWT Auth Security")
    @allure.title("JWT: missing signature segment should return 401")
    @pytest.mark.security
    def test_jwt_no_signature(self, api_factory, token):
        tampered = JWTTamperer(token).no_signature()
        resp = api_factory.anonymous_client.get(
            "/agents", headers={"Authorization": f"Bearer {tampered}"}
        )
        AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)

    @allure.story("TLS Transport Security")
    @allure.title("TLS: server should reject TLS 1.0/1.1 and accept 1.2/1.3")
    @pytest.mark.security
    def test_tls_version_enforcement(self, config):
        wazuh = config["wazuh"]
        probe = TLSProbe(wazuh["host"], wazuh["port"], timeout=wazuh.get("timeout", 10))
        results = probe.probe_versions()
        self.attach_text("\n".join(f"{v}: {s}" for v, s in results.items()), name="TLS Probe")

        for weak in ("TLSv1.0", "TLSv1.1"):
            if results.get(weak) == "accepted":
                pytest.fail(f"Server accepted deprecated weak TLS version {weak} — downgrade attack risk")

        strong = [v for v in ("TLSv1.2", "TLSv1.3") if results.get(v) == "accepted"]
        assert strong, f"Server does not accept TLS1.2/1.3, probe results: {results}"

    @allure.story("TLS Transport Security")
    @allure.title("TLS: HTTP (plaintext) access should be rejected")
    @pytest.mark.security
    def test_http_rejected(self, config):
        import requests
        wazuh = config["wazuh"]
        http_url = f"http://{wazuh['host']}:{wazuh['port']}/agents"
        try:
            resp = requests.get(http_url, timeout=wazuh.get("timeout", 10), allow_redirects=False)
            assert resp.status_code != HttpStatus.OK, "HTTP plaintext access should not succeed"
        except requests.exceptions.ConnectionError:
            pass

    @allure.story("Information Leak Protection")
    @allure.title("Info leak: 404 response contains no stack trace/path/internal IP/SQL error")
    @pytest.mark.security
    def test_info_leak_on_404(self, api_factory, token):
        resp = api_factory.auth_client.get("/agents/this_endpoint_does_not_exist_999")
        assert resp.status_code >= 400
        AssertUtil.assert_no_info_leak(resp)

    @allure.story("Information Leak Protection")
    @allure.title("Info leak: 400 (invalid param) response contains no sensitive info")
    @pytest.mark.security
    def test_info_leak_on_400(self, api_factory, token):
        resp = api_factory.auth_client.get("/agents", params={"limit": -1})
        AssertUtil.assert_no_info_leak(resp)

    @allure.story("Information Leak Protection")
    @allure.title("Info leak: 401 (no token) response contains no sensitive info")
    @pytest.mark.security
    def test_info_leak_on_401(self, api_factory):
        resp = api_factory.anonymous_client.get("/agents")
        AssertUtil.assert_status_code(resp, HttpStatus.UNAUTHORIZED)
        AssertUtil.assert_no_info_leak(resp)

    @allure.story("Input Validation & Injection Protection")
    @allure.title("Injection protection: {case[title]}")
    @pytest.mark.security
    @pytest.mark.parametrize("case", INJECTION_CASES, ids=lambda x: x["title"])
    def test_injection_resistance(self, api_factory, token, case):
        endpoint = case["endpoint"]
        if case.get("long_id"):
            endpoint = "/agents/" + ("A" * 1000)

        params = case.get("params")
        resp = api_factory.auth_client.request(case["method"], endpoint, params=params)

        assert resp.status_code != HttpStatus.INTERNAL_SERVER_ERROR, \
            f"Malicious input caused 500 — possible injection vulnerability: {endpoint}"

        AssertUtil.assert_status_code_in(resp, case["expect_status_in"])

        AssertUtil.assert_no_info_leak(resp)

    @allure.story("Brute Force Protection")
    @allure.title("Brute force: rapid wrong-credential logins must all be rejected")
    @pytest.mark.security
    @pytest.mark.slow
    def test_brute_force_wrong_credentials_blocked(self, api_factory):
        import requests
        from core.client.auth_client import AuthClient
        wazuh = api_factory.config["wazuh"]
        base = api_factory.base_url.rstrip("/")
        auth_url = f"{base}/security/user/authenticate"
        verify = wazuh.get("verify_ssl", False)

        try:
            requests.get(auth_url, timeout=5, verify=verify)
        except requests.exceptions.RequestException as e:
            pytest.skip(f"Wazuh endpoint unreachable, skip brute-force check: {e}")

        client = AuthClient(api_factory.base_url, verify, 5)

        results = []
        for i in range(10):
            ok = client.login("nonexistent_user_xyz", f"wrong_pass_{i}")
            results.append(ok)
            time.sleep(0.1)

        self.attach_text(
            f"10 wrong-credential login attempts, results: {results}",
            name="Brute Force Probe",
        )

        assert all(not r for r in results), \
            f"Wrong credentials authenticated {sum(results)} times — serious vulnerability"

    @allure.story("Brute Force Protection")
    @allure.title("No user enumeration: nonexistent vs wrong-password must look identical")
    @pytest.mark.security
    def test_no_user_enumeration(self, api_factory):
        import requests
        requests.packages.urllib3.disable_warnings()
        base = api_factory.base_url.rstrip("/")
        auth_url = f"{base}/security/user/authenticate"
        wazuh = api_factory.config["wazuh"]
        verify = wazuh.get("verify_ssl", False)
        valid_user = wazuh["username"]

        try:
            r_nonexist = requests.get(
                auth_url, auth=("definitely_not_exist_xyz", "x"),
                verify=verify, timeout=5,
            )
            r_wrongpass = requests.get(
                auth_url, auth=(valid_user, "totally_wrong_pass"),
                verify=verify, timeout=5,
            )
        except requests.exceptions.RequestException as e:
            pytest.skip(f"Wazuh endpoint unreachable, skip enumeration check: {e}")

        self.attach_text(
            f"nonexistent -> {r_nonexist.status_code} {r_nonexist.text}\n"
            f"wrong-pass  -> {r_wrongpass.status_code} {r_wrongpass.text}",
            name="User Enumeration Probe",
        )

        assert r_nonexist.status_code == 401, \
            f"nonexistent user returned {r_nonexist.status_code}"
        assert r_wrongpass.status_code == 401, \
            f"valid user + wrong password returned {r_wrongpass.status_code}"
        assert r_nonexist.text == r_wrongpass.text, \
            "response differs between nonexistent and wrong-password — user enumeration possible"
