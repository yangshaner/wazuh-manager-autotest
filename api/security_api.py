from core.model.response import APIResponse
from api.base_api import BaseApi


class SecurityApi(BaseApi):

    def health_check(self) -> APIResponse:
        return self.get("/")
