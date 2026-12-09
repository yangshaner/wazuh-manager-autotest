import requests
from urllib3.exceptions import InsecureRequestWarning
import urllib3

from common.logger import logger
from core.exceptions import ApiRequestError
from core.model.context import Context
from core.model.response import APIResponse

urllib3.disable_warnings(InsecureRequestWarning)


def _mask_headers(headers: dict) -> dict:
    if not headers:
        return {}
    masked = dict(headers)
    if "Authorization" in masked:
        masked["Authorization"] = "Bearer ***"
    return masked


def _snapshot_request(method: str, url: str, kwargs: dict) -> dict:
    return {
        "method": method,
        "url": url,
        "params": kwargs.get("params"),
        "json": kwargs.get("json"),
        "headers": _mask_headers(kwargs.get("headers")),
        "timeout": kwargs.get("timeout"),
    }


class HttpClient:

    def __init__(self, base_url: str = None, verify_ssl: bool = False, timeout: int = 30):
        self.base_url = base_url.strip().rstrip("/") if base_url else ''
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = verify_ssl

        self.session.headers.update({
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        })

    def _build_url(self, endpoint: str) -> str:
        endpoint = endpoint.rstrip("/")
        if self.base_url:
            return f"{self.base_url}{endpoint}"
        return endpoint

    def _log_request(self, method: str, url: str, **kwargs):
        logger.info(f"{method} {url}")

        if 'headers' in kwargs:
            headers = kwargs['headers'].copy()
            if 'Authorization' in headers:
                headers['Authorization'] = 'Bearer ***'
            logger.debug(f"headers: {headers}")

            if 'json' in kwargs:
                logger.debug(f"Body: {kwargs['json']}")

            if 'params' in kwargs:
                logger.debug(f"Params: {kwargs['params']}")

    def _log_response(self, response: requests.Response):
        logger.info(f"{response.status_code} - {response.url}")

        if response.status_code >= 400:
            logger.error(f"response error: {response.text[:500]}")
        else:
            logger.debug(f"response: {response.text[:200]}")

    def request(self, method: str, endpoint: str, **kwargs) -> APIResponse:
        url = self._build_url(endpoint)

        kwargs.setdefault('timeout', self.timeout)
        kwargs.setdefault('verify', self.verify_ssl)

        Context.set("last_request", _snapshot_request(method, url, kwargs))
        Context.set("last_response", None)

        self._log_request(method, url, **kwargs)

        try:
            response = self.session.request(method, url, **kwargs)
            self._log_response(response)
            Context.set("last_response", {
                "status_code": response.status_code,
                "text": response.text[:4000],
                "truncated": len(response.text) > 4000,
            })
            return APIResponse(response)
        except requests.exceptions.Timeout as e:
            logger.error(f"request timeout: {method} {url}")
            Context.set("last_response", {"error": f"timeout: {e!r}"})
            raise ApiRequestError(method=method, url=url, cause=e) from e
        except requests.exceptions.ConnectionError as e:
            logger.error(f"connection error: {method} {url}")
            Context.set("last_response", {"error": f"connection error: {e!r}"})
            raise ApiRequestError(method=method, url=url, cause=e) from e
        except Exception as e:
            logger.error(f"request error: {method} {url}, error: {e}")
            Context.set("last_response", {"error": f"{type(e).__name__}: {e!r}"})
            raise ApiRequestError(method=method, url=url, cause=e) from e

    def get(self, endpoint: str, **kwargs) -> APIResponse:
        return self.request('GET', endpoint, **kwargs)

    def post(self, endpoint: str, **kwargs) -> APIResponse:
        return self.request('POST', endpoint, **kwargs)

    def put(self, endpoint: str, **kwargs) -> APIResponse:
        return self.request('PUT', endpoint, **kwargs)

    def delete(self, endpoint: str, **kwargs) -> APIResponse:
        return self.request('DELETE', endpoint, **kwargs)

    def set_headers(self, key: str, value: str):
        self.session.headers[key] = value

    def set_auth_token(self, token: str):
        self.set_headers('Authorization', f'Bearer {token}')
