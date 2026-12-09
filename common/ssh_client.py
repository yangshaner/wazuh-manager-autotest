from __future__ import annotations

import logging
from typing import Optional, Tuple

from core.exceptions import FrameworkError

logger = logging.getLogger(__name__)

try:
    import paramiko
except ImportError:
    paramiko = None


class SshError(FrameworkError):

    def __init__(self, message: str = "", host: str = None, port: int = None,
                 username: str = None, operation: str = None, cause=None):
        self.host = host
        self.port = port
        self.username = username
        self.operation = operation
        self.cause = cause

        ctx = {k: v for k, v in {
            "host": host, "port": port, "username": username, "operation": operation,
        }.items() if v is not None}

        if not message:
            target = f"{username}@{host}:{port}" if host else ""
            message = f"ssh {operation or 'request'} failed"
            if target:
                message += f" ({target})"
            if cause:
                message += f" | cause={cause!r}"

        super().__init__(message, context=ctx)


class SshClient:
    def __init__(
        self,
        host: str,
        port: int = 22,
        username: Optional[str] = None,
        password: Optional[str] = None,
        key_path: Optional[str] = None,
        timeout: int = 15,
    ) -> None:
        if paramiko is None:
            raise SshError(
                "paramiko is not installed; install it with: pip install paramiko"
            )
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.key_path = key_path
        self.timeout = timeout
        self._client: Optional["paramiko.SSHClient"] = None

    def connect(self) -> "SshClient":
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kwargs = dict(
            hostname=self.host,
            port=self.port,
            username=self.username,
            timeout=self.timeout,
            allow_agent=False,
            look_for_keys=False,
        )
        if self.key_path:
            kwargs["key_filename"] = self.key_path
        else:
            kwargs["password"] = self.password
        try:
            client.connect(**kwargs)
        except Exception as exc:
            raise SshError(
                f"SSH connect to {self.username}@{self.host}:{self.port} failed: {exc}",
                host=self.host, port=self.port, username=self.username,
                operation="connect", cause=exc,
            ) from exc
        self._client = client
        logger.info("SSH connected to %s@%s:%s", self.username, self.host, self.port)
        return self

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def __enter__(self) -> "SshClient":
        return self.connect()

    def __exit__(self, *exc) -> None:
        self.close()

    def _assert_connected(self) -> None:
        if self._client is None:
            raise SshError("SSH client is not connected")

    def exec(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        self._assert_connected()
        _, stdout, stderr = self._client.exec_command(command, timeout=timeout)
        exit_code = stdout.channel.recv_exit_status()
        return (
            exit_code,
            stdout.read().decode("utf-8", errors="replace"),
            stderr.read().decode("utf-8", errors="replace"),
        )

    def exec_sudo(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        self._assert_connected()
        if self.password:
            cmd = f"sudo -S -p '' {command}"
        else:
            cmd = f"sudo -n {command}"
        stdin, stdout, stderr = self._client.exec_command(cmd, timeout=timeout)
        if self.password:
            try:
                stdin.write(self.password + "\n")
                stdin.flush()
            except Exception:
                pass
        exit_code = stdout.channel.recv_exit_status()
        return (
            exit_code,
            stdout.read().decode("utf-8", errors="replace"),
            stderr.read().decode("utf-8", errors="replace"),
        )
