import yaml
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f)


def _load_env():
    env_path = BASE_DIR / "config" / "env.yml"
    if env_path.exists():
        return Config.load(env_path)
    example = BASE_DIR / "config" / "env.yml.example"
    if example.exists():
        return Config.load(example)
    return {}


config = Config.load(BASE_DIR / "config" / "config.yaml")
env = _load_env()
