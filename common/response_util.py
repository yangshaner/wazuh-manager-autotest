from typing import Dict, List, Optional


class ResponseUtil:

    @staticmethod
    def get_affected_items(response) -> List[Dict]:
        data = response.json()

        if "affected_items" in data:
            return data["affected_items"]
        elif "data" in data and "affected_items" in data["data"]:
            return data["data"]["affected_items"]
        else:
            return []

    @staticmethod
    def get_total_affected(response) -> int:
        data = response.json()

        if "total_affected_items" in data:
            return data["total_affected_items"]
        elif "data" in data and "total_affected_items" in data["data"]:
            return data["data"]["total_affected_items"]
        else:
            return 0

    @staticmethod
    def get_first_item(response) -> Optional[Dict]:
        items = ResponseUtil.get_affected_items(response)
        return items[0] if items else None

    @staticmethod
    def extract_data(response, field: str, default=None):
        data = response.json()

        if field in data:
            return data[field]

        if 'data' in data and field in data['data']:
            return data['data'][field]

        items = ResponseUtil.get_affected_items(response)
        if items and field in items[0]:
            return items[0][field]

        return default

    @staticmethod
    def get_all_components_status(response) -> Dict:
        item = ResponseUtil.get_first_item(response)
        if not item:
            return {}

        return {k: v for k, v in item.items()
                if k.startswith("wazuh_") or k.startswith("wazuh-")}
