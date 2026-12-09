import base64
import json
import socket
import ssl
from typing import Dict, List, Optional, Tuple

from core.exceptions import JWTError

LEAK_PATTERNS = {
    "stack_trace": ["Traceback", "File \"", "line ", "at java.", "Exception", "NullPointerException"],
    "file_path":   ["/etc/", "/var/", "C:\\", "/home/", "/root/", "/tmp/"],
    "internal_ip": ["127.0.0.1", "localhost", "10.0.0.", "192.168.", "172.16."],
    "sql_error":   ["SQL syntax", "mysql_", "ORA-", "PostgreSQL", "sqlite3", "unclosed quotation"],
    "credential":  ["password", "passwd", "secret", "api_key", "private_key", "token="],
    "os_command":  ["bin/sh", "bin/bash", "cmd.exe", "powershell", "whoami", "id; "],
}

MAX_ERROR_BODY_LEN = 2048


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (4 - len(data) % 4) if len(data) % 4 else ""
    return base64.urlsafe_b64decode(data + padding)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class JWTTamperer:

    def __init__(self, token: str):
        parts = token.split(".")
        if len(parts) != 3:
            raise JWTError("illegal JWT: should be header.payload.signature three parts",
                           token=token)
        self.header_b64, self.payload_b64, self.signature_b64 = parts

    def _header(self) -> dict:
        return json.loads(_b64url_decode(self.header_b64))

    def _payload(self) -> dict:
        return json.loads(_b64url_decode(self.payload_b64))

    def valid(self) -> str:
        return f"{self.header_b64}.{self.payload_b64}.{self.signature_b64}"

    def truncated(self) -> str:
        return f"{self.header_b64}.{self.payload_b64}.{self.signature_b64[:8]}"

    def no_signature(self) -> str:
        return f"{self.header_b64}.{self.payload_b64}."

    def alg_none(self) -> str:
        header = self._header()
        header["alg"] = "none"
        new_header = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
        return f"{new_header}.{self.payload_b64}."

    def tamper_payload(self, field: str, value) -> str:
        payload = self._payload()
        payload[field] = value
        new_payload = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
        return f"{self.header_b64}.{new_payload}.{self.signature_b64}"

    def forge_signature(self) -> str:
        fake_sig = _b64url_encode(b"forged_signature_value")
        return f"{self.header_b64}.{self.payload_b64}.{fake_sig}"


class LeakScanner:

    def __init__(self, patterns: Dict[str, List[str]] = None):
        self.patterns = patterns or LEAK_PATTERNS

    def scan_text(self, text: str) -> Dict[str, List[str]]:
        if not text:
            return {}
        text_lower = text.lower()
        hits: Dict[str, List[str]] = {}
        for leak_type, keywords in self.patterns.items():
            matched = [kw for kw in keywords if kw.lower() in text_lower]
            if matched:
                hits[leak_type] = matched
        return hits

    def scan_response(self, response) -> Dict[str, List[str]]:
        hits = self.scan_text(response.text)
        header_text = " ".join(f"{k}: {v}" for k, v in response.headers.items())
        header_hits = self.scan_text(header_text)
        for k, v in header_hits.items():
            hits.setdefault(f"header:{k}", []).extend(v)
        return hits

    @staticmethod
    def is_error_body_oversized(response, limit: int = MAX_ERROR_BODY_LEN) -> bool:
        if response.status_code >= 400:
            return len(response.text) > limit
        return False


class TLSProbe:

    TLS_VERSIONS = {
        "TLSv1.0": ssl.TLSVersion.TLSv1 if hasattr(ssl.TLSVersion, "TLSv1") else None,
        "TLSv1.1": ssl.TLSVersion.TLSv1_1 if hasattr(ssl.TLSVersion, "TLSv1_1") else None,
        "TLSv1.2": ssl.TLSVersion.TLSv1_2,
        "TLSv1.3": ssl.TLSVersion.TLSv1_3,
    }

    def __init__(self, host: str, port: int, timeout: float = 5.0):
        self.host = host
        self.port = port
        self.timeout = timeout

    def _connect(self, min_version: ssl.TLSVersion, max_version: ssl.TLSVersion) -> Tuple[bool, str]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = min_version
            ctx.maximum_version = max_version
        except (ValueError, AttributeError):
            return False, f"unsupported range {min_version}-{max_version}"

        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            with ctx.wrap_socket(sock, server_hostname=self.host) as ssock:
                negotiated = ssock.version()
                return True, negotiated or "unknown"
        except ssl.SSLError as e:
            return False, f"SSLError: {e.reason}"
        except OSError as e:
            return False, f"OSError: {e}"
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def probe_versions(self) -> Dict[str, str]:
        results: Dict[str, str] = {}
        for name, version in self.TLS_VERSIONS.items():
            if version is None:
                results[name] = "client_unsupported"
                continue
            ok, detail = self._connect(version, version)
            results[name] = "accepted" if ok else f"rejected({detail})"
        return results

    def get_cert_info(self) -> Optional[dict]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            with ctx.wrap_socket(sock, server_hostname=self.host) as ssock:
                return ssock.getpeercert()
        except Exception:
            return None
        finally:
            try:
                sock.close()
            except OSError:
                pass
