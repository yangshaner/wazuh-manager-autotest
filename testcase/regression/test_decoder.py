import pytest
import allure

from core.base_test import BaseTest
from core.enums import HttpStatus
from common.assert_util import AssertUtil
from common.response_util import ResponseUtil


@allure.epic("Wazuh API Testing")
@allure.feature("Decoder Management")
class TestDecoder(BaseTest):

    @allure.title("Decoder list default query succeeds")
    @pytest.mark.smoke
    @pytest.mark.regression
    def test_get_decoders(self, decoder_api):
        response = decoder_api.get_decoders()
        AssertUtil.assert_status_code(response, HttpStatus.OK)
        data = response.json()["data"]
        assert data["total_affected_items"] >= 0
        assert isinstance(data["affected_items"], list)

    @allure.title("Decoder list limit=1 pagination boundary")
    @pytest.mark.regression
    def test_get_decoders_limit(self, decoder_api):
        response = decoder_api.get_decoders({"limit": 1})
        AssertUtil.assert_status_code(response, HttpStatus.OK)
        items = response.json()["data"]["affected_items"]
        assert len(items) <= 1

    @allure.title("limit=0 invalid boundary value returns 400")
    @pytest.mark.regression
    def test_get_decoders_invalid_limit(self, decoder_api):
        response = decoder_api.get_decoders({"limit": 0})
        AssertUtil.assert_status_code(response, HttpStatus.BAD_REQUEST)

    @allure.title("Dynamically get first decoder and query detail by name")
    @pytest.mark.regression
    def test_decoder_detail_dynamic(self, decoder_api):
        first = ResponseUtil.get_first_item(decoder_api.get_decoders({"limit": 1}))
        if first is None:
            pytest.skip("No decoder data in environment")

        name = first["name"]
        response = decoder_api.get_decoder_by_name(name)
        AssertUtil.assert_status_code(response, HttpStatus.OK)

        detail = ResponseUtil.get_first_item(response)
        assert detail is not None
        assert detail["name"] == name
