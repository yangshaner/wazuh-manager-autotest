import pytest

from common.assert_util import AssertUtil
from core.security_utils import LeakScanner
from core.validator import SoftAssert
from core.exceptions import SchemaValidationError


class _FakeResponse:

    def __init__(self, status_code=200, text="", json_data=None, headers=None):
        self.status_code = status_code
        self.text = text
        self._json = json_data if json_data is not None else {}
        self.headers = headers if headers is not None else {}

    def json(self):
        return self._json


class TestAssertionTeeth:

    def test_assert_status_code_raises_on_mismatch(self):
        resp = _FakeResponse(status_code=401, text='{"detail":"Unauthorized"}')
        with pytest.raises(AssertionError):
            AssertUtil.assert_status_code(resp, 200)

    def test_assert_status_code_passes_on_match(self):
        resp = _FakeResponse(status_code=200)
        AssertUtil.assert_status_code(resp, 200)  # must not raise

    def test_assert_status_code_in_raises(self):
        resp = _FakeResponse(status_code=200)
        with pytest.raises(AssertionError):
            AssertUtil.assert_status_code_in(resp, [400, 404])

    def test_soft_assert_collects_failures_and_raises(self):
        sa = SoftAssert()
        sa.check(False, "first mismatch")
        sa.check(True, "this one is fine")
        sa.check(False, "second mismatch")
        assert len(sa.errors) == 2, "SoftAssert did not collect both failures"
        with pytest.raises(SchemaValidationError):
            sa.assert_all()

    def test_soft_assert_clean_does_not_raise(self):
        sa = SoftAssert()
        sa.check(True, "ok")
        sa.equal(1, 1, "one equals one")
        sa.assert_all()

    def test_leak_scanner_flags_obvious_leak(self):
        resp = _FakeResponse(
            status_code=500,
            text='Traceback (most recent call last): File "/etc/passwd", line 1',
        )
        hits = LeakScanner().scan_response(resp)
        assert hits, "LeakScanner missed an obvious stack-trace + path leak"
        with pytest.raises(AssertionError):
            AssertUtil.assert_no_info_leak(resp)

    def test_leak_scanner_clean_response_passes(self):
        resp = _FakeResponse(
            status_code=404, text='{"title":"Not Found","detail":"unknown resource"}'
        )
        AssertUtil.assert_no_info_leak(resp)

    def test_oversized_error_body_is_flagged(self):
        resp = _FakeResponse(status_code=500, text="x" * 3000)
        with pytest.raises(AssertionError):
            AssertUtil.assert_no_info_leak(resp)
