from common.logger import logger
from core.model.context import Context
from core.model.response import APIResponse
from api.base_api import BaseApi


class LoginApi(BaseApi):

    def login(self, username: str = None, password: str = None) -> bool:
        wazuh = self.config["wazuh"]
        username = username if username is not None else wazuh["username"]
        password = password if password is not None else wazuh["password"]

        success = self.client.login(username, password)
        if success:
            Context.set("token", self.client.token)
            Context.set("username", username)
        return success

    def get_token(self):
        return self.client.token

    def logout(self):
        self.client._token = None
        Context.clear()
        logger.info("has been logout")

    def authenticate_with_bad_token(self, token: str) -> APIResponse:
        self.client.set_auth_token(token)
        return self.client.get("/agents", params={"limit": 1})
