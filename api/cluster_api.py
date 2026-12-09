from common.logger import logger
from core.model.response import APIResponse
from api.base_api import BaseApi


class ClusterApi(BaseApi):

    def get_status(self) -> APIResponse:
        logger.info("get cluster status")
        return self.get("/cluster/status")

    def get_nodes(self, params: dict = None) -> APIResponse:
        logger.info("get cluster nodes")
        return self.get("/cluster/nodes", params=params)

    def get_local_node(self) -> APIResponse:
        logger.info("get cluster local node info")
        return self.get("/cluster/local/info")
