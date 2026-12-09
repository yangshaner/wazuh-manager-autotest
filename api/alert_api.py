from common.logger import logger
from core.model.response import APIResponse
from api.base_api import BaseApi


class AlertApi(BaseApi):

    def get_alerts(self, params: dict = None) -> APIResponse:
        logger.info("get alerts list")
        return self.get('/alerts', params=params)
