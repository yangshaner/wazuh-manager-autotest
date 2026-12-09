from typing import Any, Dict, List
from common.logger import logger


class AssertUtil:

    @staticmethod
    def assert_status_code(response, expected_code: int):
        assert response.status_code == expected_code, \
            f"status code error: expected {expected_code}, actual {response.status_code}, body: {response.text}"
        logger.info(f"status code passed: {expected_code}")

    @staticmethod
    def assert_status_code_in(response, expected_codes: List[int]):
        assert response.status_code in expected_codes, \
            (f"status code error: expected one of {expected_codes}, actual {response.status_code}, "
             f"body: {response.text[:200]}")
        logger.info(f"status code passed: {response.status_code} in {expected_codes}")

    @staticmethod
    def assert_response_field(response, field: str, expected_value: Any):
        data = response.json()
        actual_value = data.get(field)
        assert actual_value == expected_value, \
            f"field '{field}' value error: expected {expected_value}, actual {actual_value}"
        logger.info(f"field '{field}' passed: {expected_value}")

    @staticmethod
    def assert_response_contain(response, expected_data: Dict):
        data = response.json()
        for key, value in expected_data.items():
            assert data.get(key) == value, \
                f"response key '{key}' do not match: expected {value}, actual {data.get(key)}"
        logger.info(f"response data passed: {expected_data}")

    @staticmethod
    def assert_response_schema(response, required_fields: List[str]):
        data = response.json()
        for field in required_fields:
            assert field in data, f"field '{field}' is required"
            assert data[field] is not None, f"field '{field}' can not be None"
        logger.info(f"schema passed, contained fields: {required_fields}")

    @staticmethod
    def assert_response_not_empty(response, field: str):
        data = response.json()
        value = data.get(field)
        assert value, f"field '{field}' is None"
        assert len(value) > 0, f"field '{field}' is empty"
        logger.info(f"field '{field}' is not empty, length: {len(value)}")

    @staticmethod
    def assert_wazuh_response(response, expected_status: int = 200):
        assert response.status_code == expected_status, \
            f"status code error: expected {expected_status}, actual {response.status_code}"

        data = response.json()

        error_code = data.get("data", {}).get("error", 0)
        if error_code != 0:
            error_msg = data.get("message", "unknown error")
            raise AssertionError(f"Wazuh API error {error_code}: {error_msg}")

        logger.info(f"wazuh response passed, status={response.status_code}")
        return data

    @staticmethod
    def assert_components_status(response, min_running: int = 1):
        from common.response_util import ResponseUtil
        components = ResponseUtil.get_all_components_status(response)

        assert components, "no components status found"

        running = [k for k, v in components.items() if v == "running"]
        stopped = [k for k, v in components.items() if v == "stopped"]

        assert len(running) >= min_running, \
            f"running components ({len(running)}) less than expected ({min_running})"

        logger.info(f"components status: running={len(running)}, stopped={len(stopped)}")
        logger.debug(f"running: {running}")
        logger.debug(f"stopped: {stopped}")

        return components

    @staticmethod
    def assert_no_info_leak(response):
        from core.security_utils import LeakScanner
        scanner = LeakScanner()

        assert not scanner.is_error_body_oversized(response), \
            f"error response body too large ({len(response.text)} chars), may leak internal info: {response.text[:300]}"

        hits = scanner.scan_response(response)
        assert not hits, f"response contains sensitive info leak: {hits}"
        logger.info("info leak check passed")
