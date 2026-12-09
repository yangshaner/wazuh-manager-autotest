from __future__ import annotations

import pytest

from common.ssh_client import SshClient, SshError
from fixture.login_fixture import config


@pytest.fixture(scope="session")
def agent_cfg(config) -> dict:
    return config.get("agent") or {}


@pytest.fixture(scope="session")
def agent_ssh(agent_cfg):
    host = agent_cfg.get("host")
    user = agent_cfg.get("ssh_user")
    has_secret = bool(agent_cfg.get("ssh_password") or agent_cfg.get("ssh_key_path"))

    client = None
    if host and user and has_secret:
        client = SshClient(
            host=host,
            port=int(agent_cfg.get("ssh_port", 22)),
            username=user,
            password=agent_cfg.get("ssh_password"),
            key_path=agent_cfg.get("ssh_key_path"),
            timeout=int(agent_cfg.get("ssh_timeout", 15)),
        )
        try:
            client.connect()
        except SshError:
            client = None
        except Exception:
            client = None

    yield client
    if client is not None:
        client.close()
