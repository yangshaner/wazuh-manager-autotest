# Wazuh Manager API 自动化测试

> 基于 `pytest` 的 Wazuh Manager API 自动化测试框架，覆盖单接口回归、多接口业务场景、端到端告警链路与 **API 安全基线**，配套 Allure 可视化报告与 GitHub Actions 流水线。

![Python](https://img.shields.io/badge/Python-3.10%2B-blue) ![pytest](https://img.shields.io/badge/pytest-8.x-orange) ![Allure](https://img.shields.io/badge/Allure-Report-green) ![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF)

## 特性

- **124 条用例**：冒烟 / 回归 / 安全基线 / 数据驱动 / 端到端 / 守护，全量实测 123 passed / 1 skipped / 0 failed
- **真实端到端链路**：通过 SSH 控制真实 Agent，验证「Agent 产生事件 → Manager 规则触发 → Indexer 落库」
- **API 安全基线**：覆盖 OWASP API Top 10（JWT 篡改 / TLS 弱版本 / 注入 / 信息泄露 / RBAC 越权 / 暴力破解 / 用户枚举）
- **失败可诊断**：用例失败时报告自动挂载失败分类、最近请求 / 响应、环境信息，定位不看代码
- **CI 流水线**：self-hosted runner，push 自动回归，E2E / Security 手动触发，报告归档
## 技术栈

`pytest` · `requests` · `PyYAML` · `pytest-html` · `allure-pytest` · `pytest-rerunfailures` · `pytest-xdist` · `python-dotenv` · `GitHub Actions`

## 运行环境

- Python 3.10+
- 可访问的 Wazuh Manager API
- 端到端用例另需：Agent SSH 凭据、Indexer（OpenSearch）连接
- 查看 Allure HTML 报告需安装 Allure CLI（可选，CI 已内置）

## 快速开始

```bash
pip install -r requirements.txt

python run.py smoke        
python run.py regression   
python run.py security     
python run.py scenario     
python run.py all

allure generate report/result -o report/allure-html --clean
```

## 测试报告

每次运行生成 Allure 报告（`report/allure-html`）和 pytest-html 报告（`report/reports.html`），产物不入库；CI 会归档为 Artifacts 并输出 Job Summary。

**Allure 概览**（一次全量运行：115 用例 100% 通过，各套件分布）：

![Allure 概览](screenshots/allure-overview.png)

**失败示例**（环境不可达时，失败被清晰抛出并附带日志，便于区分环境问题与用例问题）：

![pytest-html 失败示例](screenshots/pytest-html-fail.png)

## 参考

- Wazuh API 官方文档：https://documentation.wazuh.com/current/user-manual/api/index.html
- OWASP API Security Top 10：https://owasp.org/API-Security/

