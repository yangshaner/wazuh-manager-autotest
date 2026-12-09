from common.logger import logger
from core.model.response import APIResponse
from api.base_api import BaseApi


class ManagerAPI(BaseApi):

    def get_status(self) -> APIResponse:
        logger.info("get manager status")
        return self.get("/manager/status")

    def get_info(self) -> APIResponse:
        logger.info("get manager info")
        return self.get("/manager/info")

    def get_logs(self, params: dict = None) -> APIResponse:
        logger.info("get manager logs")
        return self.get("/manager/logs", params=params)

    def get_configuration(self) -> APIResponse:
        logger.info("get manager configuration")
        return self.get("/manager/configuration")

    def get_stats(self) -> APIResponse:
        logger.info("get manager stats")
        return self.get("/manager/stats")
