import allure
import pytest

from core.base_test import BaseTest
from core.enums import HttpStatus
from common.assert_util import AssertUtil


@allure.epic("Wazuh API Testing")
@allure.feature("Cluster Management")
class TestCluster(BaseTest):

    @allure.title("Cluster status field values are valid")
    @pytest.mark.regression
    def test_cluster_status(self, cluster_api):
        response = cluster_api.get_status()
        AssertUtil.assert_status_code(response, HttpStatus.OK)
        data = response.json()["data"]

        assert data["enabled"] in ("yes", "no"), f"enabled value is invalid: {data['enabled']}"
        if data["enabled"] == "no":
            assert data.get("running") == "no"

    @allure.title("Cluster node list endpoint is accessible")
    @pytest.mark.regression
    def test_cluster_nodes(self, cluster_api):
        status = cluster_api.get_status().json()["data"]
        if status["enabled"] != "yes":
            pytest.skip("Skip node list validation in standalone mode")

        response = cluster_api.get_nodes()
        AssertUtil.assert_status_code(response, HttpStatus.OK)
        assert "affected_items" in response.json()["data"]
