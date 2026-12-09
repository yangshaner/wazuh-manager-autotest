from typing import Optional

from core.client.auth_client import AuthClient
from core.model.response import APIResponse


class BaseApi:
    def __init__(self, client: AuthClient, config: Optional[dict] = None):
        self.client = client
        self.config = config or {}

    def get(self, endpoint: str, **kwargs) -> APIResponse:
        return self.client.get(endpoint, **kwargs)

    def post(self, endpoint: str, **kwargs) -> APIResponse:
        return self.client.post(endpoint, **kwargs)

    def put(self, endpoint: str, **kwargs) -> APIResponse:
        return self.client.put(endpoint, **kwargs)

    def delete(self, endpoint: str, **kwargs) -> APIResponse:
        return self.client.delete(endpoint, **kwargs)
