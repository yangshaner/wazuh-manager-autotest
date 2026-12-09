from typing import Optional

from common.logger import logger
from core.model.response import APIResponse
from api.base_api import BaseApi


class AgentApi(BaseApi):

    def get_agents(self, params: dict = None) -> APIResponse:
        logger.info("get agents list")
        return self.get("/agents", params=params)

    def get_agent_by_id(self, agent_id: str) -> APIResponse:
        logger.info(f"get agent detail by id: {agent_id}")
        return self.get("/agents", params={"agents_list": agent_id})

    def get_agent_dict(self, agent_id: str) -> Optional[dict]:
        resp = self.get_agent_by_id(agent_id)
        items = resp.json().get("data", {}).get("affected_items", []) or []
        return items[0] if items else None

    def register_agent(self, name: str, ip: str = None) -> APIResponse:
        body = {"name": name}
        if ip:
            body["ip"] = ip
        logger.info(f"register agent: name={name} ip={ip}")
        return self.post("/agents", json=body)

    def delete_agent(self, agent_id: str, purge: bool = False,
                     status: str = "all", older_than: str = "0s") -> APIResponse:
        logger.info(f"delete agent by id: {agent_id} (older_than={older_than})")
        params = {
            "agents_list": agent_id,
            "purge": str(purge).lower(),
            "status": status,
            "older_than": older_than,
        }
        return self.delete("/agents", params=params)

    def get_agents_summary(self) -> APIResponse:
        logger.info("get agents summary")
        return self.get("/agents/summary")

    def get_agents_status(self) -> APIResponse:
        logger.info("get agents status summary")
        return self.get("/agents/summary/status")

    def get_agent_key(self) -> APIResponse:
        logger.info("get agent key")
        return self.get("/agents/insert/quick")
