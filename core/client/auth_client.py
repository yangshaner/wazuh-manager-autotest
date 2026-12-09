from common.logger import logger
from core.model.context import Context
from core.client.http_client import HttpClient
from core.model.response import APIResponse


class AuthClient(HttpClient):

    def __init__(self, base_url: str = None, verify_ssl: bool = False, timeout: int = 30):
        super().__init__(base_url, verify_ssl, timeout)
        self._token = None

    @property
    def token(self):
        if self._token:
            return self._token
        return Context.get('token')

    @token.setter
    def token(self, value):
        self._token = value
        Context.set('token', value)
        self.set_auth_token(value)

    def request(self, method: str, endpoint: str, **kwargs) -> APIResponse:
        if self.token and 'Authorization' not in kwargs.get('headers', {}):
            if 'headers' not in kwargs:
                kwargs['headers'] = {}
            kwargs['headers']['Authorization'] = f'Bearer {self.token}'

        return super().request(method, endpoint, **kwargs)

    def login(self, username: str, password: str) -> bool:
        try:
            logger.info("Wazuh Manager is logging in...")
            response = self.get(
                '/security/user/authenticate?raw=true',
                auth=(username, password)
            )

            if response.status_code == 200:
                token = response.text.strip()
                self.token = token
                logger.info(f"Wazuh Manager login successfully, token: {token[:20]}...")
                return True
            else:
                logger.error(f"Wazuh Manager login failed: {response.status_code}: {response.text}")
                return False

        except Exception as e:
            logger.error(f"Wazuh Manager login abnormal: {e}")
            return False
