from typing import Any, Dict
from threading import local

class Context:
    _local = local()

    @classmethod
    def set(cls, key: str, value: Any):
        if not hasattr(cls._local, 'data'):
            cls._local.data = {}
        cls._local.data[key] = value


    @classmethod
    def get(cls, key: str, default: Any = None) -> Any:
        if not hasattr(cls._local, 'data'):
            return default
        return cls._local.data.get(key, default)


    @classmethod
    def clear(cls):
        if hasattr(cls._local, 'data'):
            cls._local.data.clear()

    @classmethod
    def get_all(cls) -> Dict:
        if not hasattr(cls._local, 'data'):
            return {}
        return cls._local.data.copy()
