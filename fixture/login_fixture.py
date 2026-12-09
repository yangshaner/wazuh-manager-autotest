import pytest
from pathlib import Path

from api.api_factory import ApiFactory
from core.engine.executor import CaseExecutor
from common.yaml_util import YamlUtil

BASE_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def config():
    return YamlUtil.load_yaml(str(BASE_DIR / "config" / "config.yaml"))


@pytest.fixture(scope="session")
def api_factory(config) -> ApiFactory:
    return ApiFactory(config)


@pytest.fixture(scope="session")
def login_api(api_factory):
    return api_factory.login


@pytest.fixture(scope="session")
def token(login_api):
    if not login_api.login():
        pytest.fail("login failed, can not get token")
    return login_api.get_token()


@pytest.fixture(scope="function")
def agent_api(api_factory, token):
    return api_factory.agent


@pytest.fixture(scope="function")
def manager_api(api_factory, token):
    return api_factory.manager


@pytest.fixture(scope="function")
def rule_api(api_factory, token):
    return api_factory.rule


@pytest.fixture(scope="function")
def decoder_api(api_factory, token):
    return api_factory.decoder


@pytest.fixture(scope="function")
def alert_api(api_factory, token):
    return api_factory.alert


@pytest.fixture(scope="function")
def cluster_api(api_factory, token):
    return api_factory.cluster


@pytest.fixture(scope="function")
def security_api(api_factory, token):
    return api_factory.security


@pytest.fixture(scope="function")
def case_executor(api_factory, token) -> CaseExecutor:
    return CaseExecutor(api_factory.auth_client, api_factory.anonymous_client)


@pytest.fixture(scope="function")
def attacker_client(api_factory):
    return api_factory.anonymous_client


@pytest.fixture(scope="function")
def low_priv_client(api_factory, low_priv_token):
    from core.client.auth_client import AuthClient
    wazuh = api_factory.config["wazuh"]
    client = AuthClient(api_factory.base_url, wazuh.get("verify_ssl", False), wazuh.get("timeout", 30))
    if low_priv_token:
        client._token = low_priv_token
        client.set_auth_token(low_priv_token)
    return client


@pytest.fixture(scope="session")
def low_priv_token(api_factory, token):
    from core.client.auth_client import AuthClient
    from api.login_api import LoginApi

    wazuh = api_factory.config["wazuh"]

    def _login(username: str, password: str):
        client = AuthClient(
            api_factory.base_url, wazuh.get("verify_ssl", False),
            wazuh.get("timeout", 30),
        )
        login = LoginApi(client, api_factory.config)
        if login.login(username, password):
            return login.get_token()
        return None

    low_priv = api_factory.config.get("low_priv")
    if low_priv and low_priv.get("username"):
        tok = None
        try:
            tok = _login(low_priv["username"], low_priv.get("password", ""))
        except Exception:
            tok = None
        yield tok
        return

    import uuid as _uuid
    admin = api_factory.auth_client
    uname = f"rbac-tester-{_uuid.uuid4().hex[:6]}"
    upass = "T3st-P@ss-wazuh-2026"
    uid = None
    tok = None
    try:
        resp = admin.post("/security/users", json={"username": uname, "password": upass})
        if resp.status_code == 200:
            items = (resp.json().get("data") or {}).get("affected_items") or []
            if items:
                uid = items[0].get("id")
        if uid is not None:
            admin.post(f"/security/users/{uid}/roles", params={"role_ids": 4})
            tok = _login(uname, upass)
    except Exception:
        tok = None

    try:
        yield tok
    finally:
        if uid is not None:
            try:
                admin.delete("/security/users", params={"user_ids": uid})
            except Exception:
                pass
