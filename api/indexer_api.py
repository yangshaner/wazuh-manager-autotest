from __future__ import annotations

from typing import Any, List, Optional

import requests
import urllib3

from common.logger import logger
from core.exceptions import FrameworkError

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class IndexerError(FrameworkError):

    def __init__(self, message: str = "", url: str = None,
                 status_code: int = None, response_body: str = None,
                 cause=None):
        self.url = url
        self.status_code = status_code
        self.response_body = response_body
        self.cause = cause

        ctx = {k: v for k, v in {
            "url": url,
            "status_code": status_code,
        }.items() if v is not None}

        if not message:
            parts = []
            if url:
                parts.append(url)
            if status_code is not None:
                parts.append(f"status={status_code}")
            message = "indexer request failed" + (
                f" ({', '.join(parts)})" if parts else "")
            if response_body:
                message += f" | body={response_body[:300]!r}"
            if cause:
                message += f" | cause={cause!r}"

        super().__init__(message, context=ctx)


class IndexerClient:
    def __init__(
        self,
        host: str,
        port: int = 9200,
        username: str = "admin",
        password: str = "",
        verify_ssl: bool = False,
        timeout: int = 30,
        alert_index: str = "wazuh-alerts-*",
        scheme: str = "https",
    ):
        self.base_url = f"{scheme}://{host}:{port}"
        self.auth = (username, password)
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.alert_index = alert_index
        self._session = requests.Session()

    def _request(self, method: str, path: str, **kwargs) -> requests.Response:
        url = f"{self.base_url}/{path.lstrip('/')}"
        kwargs.setdefault("auth", self.auth)
        kwargs.setdefault("verify", self.verify_ssl)
        kwargs.setdefault("timeout", self.timeout)
        try:
            resp = self._session.request(method, url, **kwargs)
        except requests.RequestException as e:
            raise IndexerError(f"Indexer request failed: {e}", cause=e) from e
        logger.info(
            "indexer %s %s -> %s", method, path, resp.status_code
        )
        return resp

    def search(self, index: str, body: Optional[dict] = None,
               params: Optional[dict] = None) -> requests.Response:
        return self._request(
            "POST", f"{index}/_search", json=body or {}, params=params or {}
        )

    @staticmethod
    def _parse_sort(sort: str):
        if not sort:
            return []
        if ":" in sort:
            field, order = sort.split(":", 1)
            return [{field: {"order": order}}]
        return [sort]

    def get_alerts(self, size: int = 200, sort: str = "timestamp:desc",
                   query: Optional[dict] = None) -> requests.Response:
        body: dict = {"size": size, "sort": self._parse_sort(sort)}
        if query:
            body["query"] = query
        return self.search(self.alert_index, body=body)

    def get_alert_sources(self, size: int = 200,
                          sort: str = "timestamp:desc") -> List[dict]:
        resp = self.get_alerts(size=size, sort=sort)
        if resp.status_code != 200:
            raise IndexerError(
                f"get_alerts failed: status={resp.status_code} body={resp.text[:300]}",
                url=resp.url, status_code=resp.status_code, response_body=resp.text,
            )
        return [
            hit.get("_source", {})
            for hit in resp.json().get("hits", {}).get("hits", [])
        ]

    def find_alert_by_marker(self, agent_name: str, marker: str,
                             size: int = 200, since_minutes: int = 10) -> Optional[dict]:
        must: List[Any] = [
            {"match_phrase": {"agent.name": agent_name}},
            {"multi_match": {
                "query": marker,
                "fields": ["full_log", "rule.description", "rule.groups"],
            }},
        ]
        if since_minutes and since_minutes > 0:
            must.append({"range": {"timestamp": {"gte": f"now-{since_minutes}m"}}})
        query = {"bool": {"must": must}}
        resp = self.get_alerts(size=size, sort="timestamp:desc", query=query)
        if resp.status_code != 200:
            raise IndexerError(
                f"find_alert_by_marker failed: status={resp.status_code} "
                f"body={resp.text[:300]}",
                url=resp.url, status_code=resp.status_code, response_body=resp.text,
            )
        hits = resp.json().get("hits", {}).get("hits", [])
        if not hits:
            return None
        return hits[0].get("_source", {})

    def ping(self) -> bool:
        try:
            resp = self._request("GET", "")
            return resp.status_code == 200
        except IndexerError:
            return False
