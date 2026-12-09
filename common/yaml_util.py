import yaml
import pytest
from pathlib import Path
from typing import Any, List
from common.logger import logger


class YamlUtil:

    @staticmethod
    def load_yaml(file_path: str) -> Any:
        try:
            path = Path(file_path)
            if not path.exists():
                raise FileNotFoundError(f"YAML file does not exist: {file_path}")

            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            logger.info(f"Successfully loaded YAML file: {file_path}")
            return data
        except Exception as e:
            logger.error(f"Failed to load YAML file: {file_path}, error: {e}")
            raise

    @staticmethod
    def mark_cases(cases: List[dict], mark, match_title: str):
        return [
            pytest.param(c, id=c["title"], marks=mark)
            if c.get("title") == match_title
            else pytest.param(c, id=c["title"])
            for c in cases
        ]

    @staticmethod
    def save_yaml(file_path: str, data: Any):
        try:
            path = Path(file_path)
            path.parent.mkdir(parents=True, exist_ok=True)

            with open(path, "w", encoding="utf-8") as f:
                yaml.dump(data, f, allow_unicode=True, default_flow_style=False)
            logger.info(f"Successfully saved YAML file: {file_path}")
        except Exception as e:
            logger.error(f"Failed to save YAML file: {file_path}, error: {e}")
            raise
