from __future__ import annotations

import pytest

from api.indexer_api import IndexerClient
from fixture.login_fixture import config


@pytest.fixture(scope="session")
def indexer_cfg(config) -> dict:
    return config.get("indexer") or {}


@pytest.fixture(scope="session")
def indexer_client(config):
    indexer_cfg = config.get("indexer") or {}
    host = indexer_cfg.get("host")
    username = indexer_cfg.get("username")
    password = indexer_cfg.get("password")

    client = None
    if host and username and password:
        client = IndexerClient(
            host=host,
            port=int(indexer_cfg.get("port", 9200)),
            username=username,
            password=password,
            verify_ssl=bool(indexer_cfg.get("verify_ssl", False)),
            timeout=int(indexer_cfg.get("timeout", 30)),
            alert_index=indexer_cfg.get("alert_index", "wazuh-alerts-*"),
        )
        try:
            if not client.ping():
                client = None
        except Exception:
            client = None

    yield client
    if client is not None:
        try:
            client._session.close()
        except Exception:
            pass
