from typing import Any, List

from core import jsonpath
from core.enums import WazuhError
from core.exceptions import SchemaValidationError


class SoftAssert:

    def __init__(self):
        self._errors: List[str] = []

    def check(self, condition: bool, message: str):
        if not condition:
            self._errors.append(message)

    def equal(self, actual, expected, label: str = ""):
        self.check(actual == expected, f"{label}: expected={expected!r}, actual={actual!r}")

    def not_none(self, value, label: str = ""):
        self.check(value is not None, f"{label} should not be None")

    def contains(self, container, member, label: str = ""):
        self.check(member in container, f"{label}: {member!r} not in {container!r}")

    @property
    def errors(self) -> List[str]:
        return self._errors.copy()

    def assert_all(self):
        if self._errors:
            raise SchemaValidationError(self._errors)


class Validator:

    OPERATORS = {
        "eq": lambda a, b: a == b,
        "ne": lambda a, b: a != b,
        "gt": lambda a, b: a > b,
        "ge": lambda a, b: a >= b,
        "lt": lambda a, b: a < b,
        "le": lambda a, b: a <= b,
        "contains": lambda a, b: b in a,
        "in": lambda a, b: a in b,
        "not_null": lambda a, b: a is not None,
    }

    @staticmethod
    def _values(data: dict, path: str) -> List[Any]:
        return jsonpath.find(data, path)

    @classmethod
    def validate(cls, response, expect: dict, soft: SoftAssert = None) -> SoftAssert:
        sa = soft or SoftAssert()
        expect = expect or {}

        if "status" in expect:
            sa.equal(response.status_code, expect["status"], "http status")

        body = response.json()

        if expect.get("wazuh_error") is not None:
            sa.equal(
                body.get("data", {}).get("error", WazuhError.SUCCESS),
                expect["wazuh_error"],
                "wazuh error code",
            )

        for rule in expect.get("jsonpath", []):
            path, op, value = rule["path"], rule.get("op", "eq"), rule.get("value")
            matches = cls._values(body, path)
            sa.check(len(matches) > 0, f"jsonpath {path} matched nothing")
            if matches:
                sa.check(
                    cls.OPERATORS[op](matches[0], value),
                    f"jsonpath {path} {op} {value!r} failed, actual={matches[0]!r}",
                )

        for path in expect.get("exists", []):
            sa.check(len(cls._values(body, path)) > 0, f"jsonpath {path} should exist")

        if soft is None:
            sa.assert_all()
        return sa
