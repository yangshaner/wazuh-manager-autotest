from enum import IntEnum, Enum


class HttpStatus(IntEnum):
    OK = 200
    CREATED = 201
    NO_CONTENT = 204
    BAD_REQUEST = 400
    UNAUTHORIZED = 401
    FORBIDDEN = 403
    NOT_FOUND = 404
    METHOD_NOT_ALLOWED = 405
    CONFLICT = 409
    UNSUPPORTED_MEDIA_TYPE = 415
    TOO_MANY_REQUESTS = 429
    INTERNAL_SERVER_ERROR = 500
    SERVICE_UNAVAILABLE = 503


class Marker(str, Enum):
    SMOKE = "smoke"
    REGRESSION = "regression"
    SCENARIO = "scenario"
    SECURITY = "security"
    API = "api"
    DATADRIVEN = "datadriven"
    SLOW = "slow"
    DESTRUCTIVE = "destructive"


class AgentStatus(str, Enum):
    ACTIVE = "active"
    PENDING = "pending"
    NEVER_CONNECTED = "never_connected"
    DISCONNECTED = "disconnected"


class WazuhError(IntEnum):
    SUCCESS = 0
    RESOURCE_NOT_FOUND = 1701
    INVALID_ID = 1806
