"""Connector contract used by every deployment target."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class DeployResult:
    ok: bool
    message: str
    details: dict[str, Any] = field(default_factory=dict)


class Connector:
    id = "base"
    name = "Base Connector"
    category = "generic"
    description = ""
    supports_verify = True

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        raise NotImplementedError

    def verify(self, config: dict[str, Any]) -> DeployResult:
        return DeployResult(True, "Verification not required for this connector.")
