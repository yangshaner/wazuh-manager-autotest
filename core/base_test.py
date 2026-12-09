import allure

from common.logger import logger
from core.validator import SoftAssert, Validator


class BaseTest:
    logger = logger

    @staticmethod
    def soft_assert() -> SoftAssert:
        return SoftAssert()

    @staticmethod
    def validate(response, expect: dict) -> SoftAssert:
        return Validator.validate(response, expect)

    @staticmethod
    def step(title: str):
        return allure.step(title)

    @staticmethod
    def attach_text(body: str, name: str = "detail"):
        allure.attach(body, name=name, attachment_type=allure.attachment_type.TEXT)
