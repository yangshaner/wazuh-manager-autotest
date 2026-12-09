from api.agent_api import AgentApi
from api.alert_api import AlertApi
from api.cluster_api import ClusterApi
from api.decoder_api import DecoderApi
from api.login_api import LoginApi
from api.manager_api import ManagerAPI
from api.rule_api import RuleApi
from api.security_api import SecurityApi
from core.client.auth_client import AuthClient
from core.client.http_client import HttpClient
from core.exceptions import ConfigError


class ApiFactory:

    def __init__(self, config: dict, token: str = None):
        wazuh = config.get("wazuh")
        if not wazuh or "host" not in wazuh or "port" not in wazuh:
            raise ConfigError(
                "config.yaml is missing wazuh.host / wazuh.port configuration",
                key="wazuh.host/wazuh.port", config_file="config.yaml")

        self.config = config
        host = str(wazuh['host']).strip()
        port = str(wazuh['port']).strip()
        self.base_url = f"https://{host}:{port}"
        verify_ssl = wazuh.get("verify_ssl", False)
        timeout = wazuh.get("timeout", 30)

        self.auth_client = AuthClient(self.base_url, verify_ssl, timeout)
        if token:
            self.auth_client.token = token

        self.anonymous_client = HttpClient(self.base_url, verify_ssl, timeout)

        self._cache = {}

    def _get(self, key: str, cls):
        if key not in self._cache:
            self._cache[key] = cls(self.auth_client, self.config)
        return self._cache[key]

    @property
    def login(self) -> LoginApi:
        return self._get("login", LoginApi)

    @property
    def agent(self) -> AgentApi:
        return self._get("agent", AgentApi)

    @property
    def manager(self) -> ManagerAPI:
        return self._get("manager", ManagerAPI)

    @property
    def rule(self) -> RuleApi:
        return self._get("rule", RuleApi)

    @property
    def decoder(self) -> DecoderApi:
        return self._get("decoder", DecoderApi)

    @property
    def alert(self) -> AlertApi:
        return self._get("alert", AlertApi)

    @property
    def cluster(self) -> ClusterApi:
        return self._get("cluster", ClusterApi)

    @property
    def security(self) -> SecurityApi:
        return self._get("security", SecurityApi)
