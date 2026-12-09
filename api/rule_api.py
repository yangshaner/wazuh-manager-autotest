from common.logger import logger
from core.model.response import APIResponse
from api.base_api import BaseApi


class RuleApi(BaseApi):

    def get_rules(self, params: dict = None) -> APIResponse:
        logger.info("get rules list")
        return self.get('/rules', params=params)

    def get_rule_by_id(self, rule_id) -> APIResponse:
        logger.info(f"get rule by id: {rule_id}")
        return self.get('/rules', params={'rule_ids': rule_id})

    def get_rule_dict(self, rule_id):
        resp = self.get_rule_by_id(rule_id)
        if resp.status_code != 200:
            return None
        items = (resp.json().get('data') or {}).get('affected_items') or []
        return items[0] if items else None

    def get_rule_groups(self, params: dict = None) -> APIResponse:
        logger.info("get rule groups")
        return self.get('/rules/groups', params=params)
