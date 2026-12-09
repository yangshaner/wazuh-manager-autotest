from common.logger import logger
from core.model.response import APIResponse
from api.base_api import BaseApi


class DecoderApi(BaseApi):

    def get_decoders(self, params: dict = None) -> APIResponse:
        logger.info("get decoders list")
        return self.get('/decoders', params=params)

    def get_decoder_by_name(self, name: str) -> APIResponse:
        logger.info(f"get decoder by name: {name}")
        return self.get('/decoders', params={'q': f'name={name}'})

    def get_decoder_dict(self, name: str):
        resp = self.get_decoder_by_name(name)
        if resp.status_code != 200:
            return None
        items = (resp.json().get('data') or {}).get('affected_items') or []
        return items[0] if items else None
