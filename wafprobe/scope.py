from __future__ import annotations

from dataclasses import dataclass

from .model import HttpRequest


@dataclass
class ScopeGuard:
    allowed_hosts: set[str]

    def __post_init__(self) -> None:
        self.allowed_hosts = {host.lower().rstrip(".") for host in self.allowed_hosts}
        if not self.allowed_hosts:
            raise ValueError("scope must contain at least one host")

    def check(self, request: HttpRequest) -> None:
        host = request.host.lower().rstrip(".")
        if not any(_host_matches(host, allowed) for allowed in self.allowed_hosts):
            raise PermissionError(
                f"request host {host!r} is outside allowlist {sorted(self.allowed_hosts)!r}"
            )


def _host_matches(host: str, pattern: str) -> bool:
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host != suffix[1:]
    return False

