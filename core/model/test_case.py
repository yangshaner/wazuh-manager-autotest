from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from core.exceptions import TestCaseDataError

_ALLOWED_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH"}


@dataclass
class ExpectSpec:
    status: int
    wazuh_error: Optional[int] = None
    jsonpath: List[Dict[str, Any]] = field(default_factory=list)
    exists: List[str] = field(default_factory=list)


@dataclass
class ApiCase:
    title: str
    method: str
    endpoint: str
    params: Optional[Dict[str, Any]] = None
    json_body: Optional[Dict[str, Any]] = None
    headers: Optional[Dict[str, Any]] = None
    auth: bool = True
    expect: Optional[ExpectSpec] = None
    marks: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict) -> "ApiCase":
        for required in ("title", "method", "endpoint", "expect"):
            if required not in raw:
                raise TestCaseDataError(
                    f"case missing required field '{required}': {raw}",
                    field=required, title=raw.get("title"))

        method = raw["method"].upper()
        if method not in _ALLOWED_METHODS:
            raise TestCaseDataError(
                f"case '{raw['title']}' has invalid method: {method}",
                title=raw.get("title"), field="method")

        expect_raw = raw["expect"]
        expect = ExpectSpec(
            status=expect_raw["status"],
            wazuh_error=expect_raw.get("wazuh_error"),
            jsonpath=expect_raw.get("jsonpath", []),
            exists=expect_raw.get("exists", []),
        )
        return cls(
            title=raw["title"],
            method=method,
            endpoint=raw["endpoint"],
            params=raw.get("params"),
            json_body=raw.get("json"),
            headers=raw.get("headers"),
            auth=raw.get("auth", True),
            expect=expect,
            marks=raw.get("marks", []),
        )


class CaseLoader:

    @staticmethod
    def load_file(path) -> List[ApiCase]:
        path = Path(path)
        if not path.exists():
            raise TestCaseDataError(f"case file does not exist: {path}",
                                    case_file=str(path))
        with open(path, encoding="utf-8") as f:
            payload = yaml.safe_load(f) or {}
        raw_cases = payload.get("cases", [])
        if not isinstance(raw_cases, list):
            raise TestCaseDataError(f"{path}: 'cases' must be a list",
                                    case_file=str(path), field="cases")
        return [ApiCase.from_dict(item) for item in raw_cases]

    @staticmethod
    def load_dir(directory) -> List[ApiCase]:
        directory = Path(directory)
        cases: List[ApiCase] = []
        for yml in sorted(directory.glob("*.y*ml")):
            cases.extend(CaseLoader.load_file(yml))
        return cases
