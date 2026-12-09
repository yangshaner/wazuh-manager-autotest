from dataclasses import dataclass

from common.logger import logger
from core.exceptions import FixtureSetupError
from core.model.test_case import ApiCase
from core.validator import SoftAssert, Validator


@dataclass
class CaseResult:
    case: ApiCase
    response: object
    soft: SoftAssert

    @property
    def passed(self) -> bool:
        return not self.soft.errors


class CaseExecutor:

    def __init__(self, auth_client, anonymous_client=None):
        self._auth_client = auth_client
        self._anonymous_client = anonymous_client

    def execute(self, case: ApiCase) -> CaseResult:
        client = self._auth_client if case.auth else self._anonymous_client
        if client is None:
            raise FixtureSetupError(
                f"testcase {case.title} requires an anonymous client but no such client is provided.",
                fixture="anonymous_client", case=case.title)

        request_kwargs = {}
        if case.params is not None:
            request_kwargs["params"] = case.params
        if case.json_body is not None:
            request_kwargs["json"] = case.json_body
        if case.headers is not None:
            request_kwargs["headers"] = case.headers

        logger.info(f"[CaseExecutor] {case.method} {case.endpoint} | {case.title}")
        response = client.request(case.method, case.endpoint, **request_kwargs)

        soft = Validator.validate(response, vars(case.expect) if case.expect else {})
        return CaseResult(case=case, response=response, soft=soft)
