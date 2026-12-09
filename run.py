import pytest
import sys
import subprocess
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def run_all_tests():
    args = [
        '-v',
        '--tb=short',
        f'--alluredir={BASE_DIR}/report/result',
        str(BASE_DIR / 'testcase'),
    ]
    return pytest.main(args)


def run_smoke_tests():
    args = [
        '-v',
        '-m', 'smoke',
        f'--alluredir={BASE_DIR}/report/result',
        str(BASE_DIR / 'testcase')
    ]
    return pytest.main(args)


def run_regression_tests():
    args = [
        '-v',
        '-m', 'regression',
        f'--alluredir={BASE_DIR}/report/result',
        str(BASE_DIR / 'testcase')
    ]
    return pytest.main(args)


def run_scenario_tests():
    args = [
        '-v',
        f'--alluredir={BASE_DIR}/report/result',
        str(BASE_DIR / 'testcase' / 'e2e'),
    ]
    return pytest.main(args)


def run_e2e_tests():
    return run_scenario_tests()


def run_test_with_marker(marker):
    args = [
        '-v',
        '-m', marker,
        f'--alluredir={BASE_DIR}/report/result',
        str(BASE_DIR / 'testcase'),
    ]
    return pytest.main(args)


def generate_allure_report():
    print("Generating Allure report ...")
    subprocess.run(['allure', 'serve', str(BASE_DIR / 'report' / 'result')], check=False)


if __name__ == '__main__':
    print("Wazuh Manager API Automated testing...")

    Path(BASE_DIR / 'logs').mkdir(exist_ok=True)
    Path(BASE_DIR / 'report' / 'result').mkdir(parents=True, exist_ok=True)

    if len(sys.argv) > 1:
        command = sys.argv[1]
        if command == 'smoke':
            exit_code = run_smoke_tests()
        elif command == 'regression':
            exit_code = run_regression_tests()
        elif command == 'scenario':
            exit_code = run_scenario_tests()
        elif command == 'e2e':
            exit_code = run_e2e_tests()
        elif command == 'all':
            exit_code = run_all_tests()
        elif command == 'report':
            generate_allure_report()
            exit_code = 0
        else:
            exit_code = run_test_with_marker(command)
    else:
        exit_code = run_all_tests()

    if exit_code == 0:
        print("All tests were executed!")
        print("Check the report: run 'allure serve report/result'")
    else:
        print(f"Some tests failed! exit code: {exit_code}")

    sys.exit(exit_code)
