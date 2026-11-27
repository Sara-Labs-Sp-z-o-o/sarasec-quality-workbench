"""Shared consent and verified HTTPS transport for fixed cloud destinations."""

from __future__ import annotations

import hmac
import http.client
import os
import re
import ssl
import time
from dataclasses import dataclass
from typing import Any

from sarasec.advisory import contract
from sarasec.advisory.contract import AdviceError
from sarasec.advisory.transport import exchange_json
from sarasec.core.netgrant import in_ci_job


@dataclass(frozen=True)
class CloudEndpoint:
    host: str
    path: str
    label: str
    token_env: str
    token_header: str = "Authorization"
    token_prefix: str = "Bearer "
    token_pattern: str = r"[A-Za-z0-9_-]{16,512}"
    version_header: tuple[str, str] | None = None

    @property
    def origin(self) -> str:
        return f"https://{self.host}"

    def preview_digest(self, config: dict[str, Any], body: dict[str, Any]) -> str:
        preview = {
            "origin": self.origin,
            "path": self.path,
            "limits": contract.limits(config),
            "body": body,
        }
        if self.version_header is not None:
            preview["version_header"] = self.version_header
        return contract.digest(contract.canonical(preview).encode())

    def send(
        self, config: dict[str, Any], body: dict[str, Any], confirmation: str | None
    ) -> dict[str, Any]:
        if in_ci_job():
            raise AdviceError("cloud advice requests are disabled in CI")
        if not config["allow_cloud_review"]:
            raise AdviceError(
                f"enable allow_cloud_review to send diagnostic metadata to {self.label}"
            )
        if (
            not confirmation
            or contract.HEX.fullmatch(confirmation) is None
            or not hmac.compare_digest(confirmation, self.preview_digest(config, body))
        ):
            raise AdviceError(
                f"pass --confirm-preview with the current {self.label} preview digest"
            )
        token = os.environ.get(self.token_env, "")
        if re.fullmatch(self.token_pattern, token) is None:
            raise AdviceError(f"set {self.token_env} to a project-scoped {self.label} API key")
        headers = {self.token_header: self.token_prefix + token}
        if self.version_header is not None:
            name, version = self.version_header
            headers[name] = version
        deadline = time.monotonic() + config["timeout_s"]
        context = ssl.create_default_context()
        context.set_alpn_protocols(["http/1.1"])
        return exchange_json(
            http.client.HTTPConnection(self.host, 443),
            "POST",
            self.path,
            body,
            deadline,
            label=self.label,
            extra_headers=headers,
            tls=context,
        )
