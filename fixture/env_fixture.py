import pytest
from pathlib import Path
from common.yaml_util import YamlUtil

BASE_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def env_config():
    return YamlUtil.load_yaml(str(BASE_DIR / "config" / "env.yml"))


@pytest.fixture(scope="session")
def test_config(env_config):
    env = env_config.get('environment', 'test')
    return env_config.get(env, {})
