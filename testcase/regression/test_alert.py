import allure
import pytest

from core.base_test import BaseTest
from common.assert_util import AssertUtil
from fixture.indexer_fixture import indexer_client


def _skip_if_no_indexer(client):
    if not client:
        pytest.skip(
            "Indexer connection not configured (config.indexer.*); "
            "skipping alert query tests. Configure per docs/manual_setup.md and retry"
        )


@allure.epic("Wazuh API Testing")
@allure.feature("Alert Management")
class TestAlert(BaseTest):

    @allure.title("Alert list is queryable via Indexer (size=1)")
    @pytest.mark.regression
    def test_query_alerts(self, indexer_client):
        _skip_if_no_indexer(indexer_client)
        response = indexer_client.get_alerts(size=1)
        AssertUtil.assert_status_code(response, 200)
        body = response.json()
        hits = body.get("hits", {}).get("hits", [])
        assert isinstance(hits, list), "Indexer returned an invalid hits structure"
        total = body.get("hits", {}).get("total")
        if isinstance(total, dict):
            assert total.get("value", 0) >= 0, "total alert count should not be negative"

    @allure.title("Indexer rejects malformed query (>=400)")
    @pytest.mark.regression
    def test_invalid_query_rejected(self, indexer_client):
        _skip_if_no_indexer(indexer_client)
        response = indexer_client.search(
            indexer_client.alert_index, body={"size": "not_a_number"}
        )
        assert response.status_code >= 400, (
            f"Indexer should reject the malformed query, got status={response.status_code}, "
            f"body={response.text[:200]}"
        )
        self.logger.info(
            "Indexer rejected malformed query with status=%s", response.status_code
        )

    @allure.title("Alert query response time under 5 seconds (basic perf threshold)")
    @pytest.mark.slow
    @pytest.mark.regression
    def test_alert_response_time(self, indexer_client):
        _skip_if_no_indexer(indexer_client)
        response = indexer_client.get_alerts(size=1)
        AssertUtil.assert_status_code(response, 200)
        elapsed_ms = response.elapsed.total_seconds() * 1000
        self.logger.info(f"indexer alert query elapsed: {elapsed_ms:.0f}ms")
        assert elapsed_ms < 5000, (
            f"Alert query elapsed {elapsed_ms:.0f}ms exceeds 5000ms threshold"
        )
