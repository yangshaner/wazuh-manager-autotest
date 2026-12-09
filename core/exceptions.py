__all__ = [
    "FrameworkError",
    "ConfigError",
    "AuthError",
    "JWTError",
    "ApiRequestError",
    "ResponseParseError",
    "JSONPathError",
    "SchemaValidationError",
    "TestCaseDataError",
    "FixtureSetupError",
]


class FrameworkError(Exception):

    def __init__(self, message: str = "", context: dict = None):
        super().__init__(message)
        self.message = message
        self.context = context or {}


class ConfigError(FrameworkError):

    def __init__(self, message: str = "", key: str = None,
                 config_file: str = None, cause=None):
        self.key = key
        self.config_file = config_file
        self.cause = cause

        ctx = {k: v for k, v in {
            "key": key, "config_file": config_file,
        }.items() if v is not None}

        if not message:
            parts = []
            if key:
                parts.append(f"key={key}")
            if config_file:
                parts.append(f"file={config_file}")
            message = "configuration error" + (
                f" ({', '.join(parts)})" if parts else "")
            if cause:
                message += f" | cause={cause!r}"

        super().__init__(message, context=ctx)


class AuthError(FrameworkError):
    pass


class JWTError(AuthError):

    def __init__(self, message: str = "", token: str = None, cause=None):
        self.token = token
        self.cause = cause

        ctx = {}
        if token is not None:
            ctx["token_preview"] = (
                token[:24] + ("..." if len(token) > 24 else ""))

        if not message:
            message = "invalid JWT"
            if cause:
                message += f" | cause={cause!r}"

        super().__init__(message, context=ctx)


class ApiRequestError(FrameworkError):

    def __init__(self, message: str = "", method: str = None, url: str = None,
                 status_code: int = None, response_body: str = None, cause=None):
        self.method = method
        self.url = url
        self.status_code = status_code
        self.response_body = response_body
        self.cause = cause

        ctx = {k: v for k, v in {
            "method": method,
            "url": url,
            "status_code": status_code,
        }.items() if v is not None}

        if not message:
            parts = []
            if method and url:
                parts.append(f"{method} {url}")
            if status_code is not None:
                parts.append(f"status={status_code}")
            message = "request failed" + (f" ({', '.join(parts)})" if parts else "")
            if response_body:
                message += f" | body={response_body[:300]!r}"
            if cause:
                message += f" | cause={cause!r}"

        super().__init__(message, context=ctx)


class ResponseParseError(FrameworkError):

    def __init__(self, message: str = "", response_body: str = None,
                 content_type: str = None, cause=None):
        self.response_body = response_body
        self.content_type = content_type
        self.cause = cause

        ctx = {k: v for k, v in {
            "content_type": content_type,
        }.items() if v is not None}

        if not message:
            message = "failed to parse response"
            if content_type:
                message += f" (content_type={content_type})"
            if response_body:
                message += f" | body={response_body[:300]!r}"
            if cause:
                message += f" | cause={cause!r}"

        super().__init__(message, context=ctx)


class JSONPathError(FrameworkError):

    def __init__(self, message: str = "", path: str = None,
                 position: int = None, cause=None):
        self.path = path
        self.position = position
        self.cause = cause

        ctx = {k: v for k, v in {
            "path": path, "position": position,
        }.items() if v is not None}

        if not message:
            parts = []
            if path:
                parts.append(f"path={path!r}")
            if position is not None:
                parts.append(f"position={position}")
            message = "invalid JSONPath" + (
                f" ({', '.join(parts)})" if parts else "")
            if cause:
                message += f" | cause={cause!r}"

        super().__init__(message, context=ctx)


class TestCaseDataError(FrameworkError):

    def __init__(self, message: str = "", case_file: str = None,
                 title: str = None, field: str = None, cause=None):
        self.case_file = case_file
        self.title = title
        self.field = field
        self.cause = cause

        ctx = {k: v for k, v in {
            "case_file": case_file, "title": title, "field": field,
        }.items() if v is not None}

        if not message:
            parts = []
            if case_file:
                parts.append(f"file={case_file}")
            if title:
                parts.append(f"title={title}")
            if field:
                parts.append(f"field={field}")
            message = "invalid test case data" + (
                f" ({', '.join(parts)})" if parts else "")
            if cause:
                message += f" | cause={cause!r}"

        super().__init__(message, context=ctx)


class FixtureSetupError(FrameworkError):

    def __init__(self, message: str = "", fixture: str = None,
                 case: str = None, cause=None):
        self.fixture = fixture
        self.case = case
        self.cause = cause

        ctx = {k: v for k, v in {
            "fixture": fixture, "case": case,
        }.items() if v is not None}

        if not message:
            parts = []
            if fixture:
                parts.append(f"fixture={fixture}")
            if case:
                parts.append(f"case={case}")
            message = "fixture setup failed" + (
                f" ({', '.join(parts)})" if parts else "")
            if cause:
                message += f" | cause={cause!r}"

        super().__init__(message, context=ctx)


class SchemaValidationError(FrameworkError):

    def __init__(self, errors):
        self.errors = errors if isinstance(errors, list) else [errors]
        super().__init__("\n".join(f"- {e}" for e in self.errors))
