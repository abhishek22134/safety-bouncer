from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os

import httpx

from .models import ActionRequest, ActionStatus, DecisionOutcome, PolicyDecision

TARGET_AUTH_HEADERS_ENV_VAR = "BOUNCER_TARGET_AUTH_HEADERS"
WEBHOOK_SECRET_ENV_VAR = "BOUNCER_WEBHOOK_SECRET"


@dataclass
class ExecutionResult:
    executed: bool
    target_url: str | None = None
    status_code: int | None = None
    error: str | None = None
    executed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class NotificationResult:
    sent: bool
    webhook_url: str | None = None
    status_code: int | None = None
    error: str | None = None
    sent_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def sign_webhook_payload(secret: str, timestamp: str, body_bytes: bytes) -> str:
    signing_input = f"{timestamp}.".encode("utf-8") + body_bytes
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _load_target_auth_headers_from_env() -> dict[str, dict[str, str]]:
    raw = os.getenv(TARGET_AUTH_HEADERS_ENV_VAR, "").strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError(
            f"{TARGET_AUTH_HEADERS_ENV_VAR} must be a JSON object mapping target_system to a header dict."
        )
    result: dict[str, dict[str, str]] = {}
    for target_system, headers in parsed.items():
        if not isinstance(headers, dict):
            raise ValueError(f"Auth headers for target_system '{target_system}' must be a JSON object.")
        result[str(target_system)] = {str(k): str(v) for k, v in headers.items()}
    return result


class ActionExecutor:
    def __init__(
        self,
        target_routes: dict[str, str] | None = None,
        approval_webhook_url: str | None = None,
        target_auth_headers: dict[str, dict[str, str]] | None = None,
        webhook_secret: str | None = None,
        timeout_seconds: float = 10.0,
        client: httpx.Client | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.target_routes = dict(target_routes or {})
        self.approval_webhook_url = approval_webhook_url
        self.target_auth_headers = (
            {k: dict(v) for k, v in target_auth_headers.items()}
            if target_auth_headers is not None
            else _load_target_auth_headers_from_env()
        )
        env_secret = os.getenv(WEBHOOK_SECRET_ENV_VAR)
        self.webhook_secret = webhook_secret if webhook_secret is not None else env_secret
        self.timeout_seconds = timeout_seconds
        chosen_client = client or http_client
        self._client = chosen_client or httpx.Client(timeout=timeout_seconds)
        self._owns_client = chosen_client is None

    def _get_client(self) -> httpx.Client:
        return self._client

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    @staticmethod
    def can_execute(decision: DecisionOutcome, status: ActionStatus) -> bool:
        if decision == DecisionOutcome.DENY or status == ActionStatus.BLOCKED:
            return False
        if status == ActionStatus.REJECTED:
            return False
        if decision == DecisionOutcome.ALLOW and status == ActionStatus.COMPLETED:
            return True
        if decision == DecisionOutcome.HOLD and status == ActionStatus.APPROVED:
            return True
        return False

    def resolve_target_url(self, target_system: str, action: str) -> str | None:
        action_key = f"{target_system}:{action}"
        if action_key in self.target_routes:
            return self.target_routes[action_key]
        return self.target_routes.get(target_system)

    def _headers_for_target(
        self,
        target_system: str,
        request: ActionRequest,
        decision: PolicyDecision,
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        custom_headers = self.target_auth_headers.get(target_system)
        if custom_headers:
            headers.update(custom_headers)

        headers.update(
            {
                "Content-Type": "application/json",
                "Idempotency-Key": request.request_id,
                "X-Bouncer-Request-Id": request.request_id,
                "X-Bouncer-Decision": decision.decision.value,
            }
        )
        return headers

    def execute_action(
        self,
        request: ActionRequest,
        decision: PolicyDecision,
    ) -> ExecutionResult:
        if not self.can_execute(decision.decision, decision.status):
            return ExecutionResult(
                executed=False,
                error=(
                    f"Action not eligible for execution "
                    f"(decision={decision.decision.value}, status={decision.status.value})."
                ),
            )

        target_url = self.resolve_target_url(request.target_system, request.action)
        if not target_url:
            return ExecutionResult(
                executed=False,
                error=f"No target route configured for target_system='{request.target_system}' or action='{request.action}'.",
            )

        outbound_payload = {
            "request_id": request.request_id,
            "actor_id": request.actor_id,
            "action": request.action,
            "payload": request.payload,
            "bouncer_decision": decision.decision.value,
            "bouncer_status": decision.status.value,
            "evaluated_at": decision.evaluated_at.isoformat(),
        }
        headers = self._headers_for_target(request.target_system, request, decision)

        client = self._get_client()
        try:
            response = client.post(target_url, json=outbound_payload, headers=headers)
            response.raise_for_status()
            return ExecutionResult(
                executed=True,
                target_url=target_url,
                status_code=response.status_code,
            )
        except Exception as exc:
            status_code = getattr(getattr(exc, "response", None), "status_code", None)
            return ExecutionResult(
                executed=False,
                target_url=target_url,
                status_code=status_code,
                error=str(exc),
            )

    def notify_hold(
        self,
        request: ActionRequest,
        decision: PolicyDecision,
    ) -> NotificationResult:
        if not self.approval_webhook_url:
            return NotificationResult(sent=False, webhook_url=None)

        webhook_payload = {
            "event": "action.hold",
            "request_id": request.request_id,
            "actor_id": request.actor_id,
            "action": request.action,
            "target_system": request.target_system,
            "payload": request.payload,
            "decision": decision.decision.value,
            "status": decision.status.value,
            "matched_rules": [rule.model_dump(mode="json") for rule in decision.matched_rules],
            "evaluated_at": decision.evaluated_at.isoformat(),
        }
        body_bytes = json.dumps(webhook_payload, separators=(",", ":"), default=str).encode("utf-8")
        timestamp = datetime.now(timezone.utc).isoformat()
        headers = {
            "Content-Type": "application/json",
            "X-Bouncer-Request-Id": request.request_id,
            "X-Bouncer-Timestamp": timestamp,
        }
        if self.webhook_secret:
            headers["X-Bouncer-Signature"] = sign_webhook_payload(
                self.webhook_secret, timestamp, body_bytes
            )

        client = self._get_client()
        try:
            response = client.post(self.approval_webhook_url, content=body_bytes, headers=headers)
            response.raise_for_status()
            return NotificationResult(
                sent=True,
                webhook_url=self.approval_webhook_url,
                status_code=response.status_code,
            )
        except Exception as exc:
            status_code = getattr(getattr(exc, "response", None), "status_code", None)
            return NotificationResult(
                sent=False,
                webhook_url=self.approval_webhook_url,
                status_code=status_code,
                error=str(exc),
            )