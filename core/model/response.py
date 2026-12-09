from typing import Any, Dict, Optional


class APIResponse:

    def __init__(self, response):
        self._response = response
        self._data = None

    @property
    def status_code(self) -> int:
        return self._response.status_code

    @property
    def headers(self) -> Dict:
        return dict(self._response.headers)

    @property
    def text(self) -> str:
        return self._response.text

    def json(self) -> Dict:
        if self._data is None:
            try:
                self._data = self._response.json()
            except ValueError:
                self._data = {}
        return self._data

    def get_data(self, key: str, default: Any = None) -> Any:
        return self.json().get(key, default)

    def get_token(self) -> Optional[str]:
        data = self.json()
        if 'data' in data and 'token' in data['data']:
            return data['data']['token']
        if 'token' in data:
            return data['token']
        return None

    def __str__(self):
        return f"APIResponse(status: {self.status_code}, data: {self.json()})"
