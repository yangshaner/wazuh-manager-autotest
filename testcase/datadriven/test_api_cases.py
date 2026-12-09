from pathlib import Path

import allure
import pytest

from core.model.test_case import CaseLoader

BASE_DIR = Path(__file__).resolve().parent.parent.parent
CASES_DIR = BASE_DIR / "data" / "api_cases"

all_cases = CaseLoader.load_dir(CASES_DIR)


@allure.epic("Wazuh API test")
@allure.feature("Declarative data-driven approach")
class TestApiCases:

    @allure.title("Engine usage cases：{case.title}")
    @pytest.mark.datadriven
    @pytest.mark.regression
    @pytest.mark.parametrize("case", all_cases, ids=lambda c: c.title)
    def test_run_api_case(self, case_executor, case):
        result = case_executor.execute(case)
        result.soft.assert_all()
