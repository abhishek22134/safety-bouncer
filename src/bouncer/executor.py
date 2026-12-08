from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field
import httpx

from .models import ActionRequest, ActionStatus, DecisionOutcome, PolicyDecision


class ExecutionResult(BaseModel):
    executed: bool
    target_url: str | None = None
    status_code: int | None = None
    response_body: Any = None
    error: str | None = None
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class NotificationResult(BaseModel):
    sent: bool
    webhook_url: str | None = None
    status_code: int | None = None
    error: str | None = None
    sent_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ActionExecutor:
    """Forwards ALLOW / APPROVED actions to downstream systems and dispatches HOLD alerts."""

    def __init__(
        self,
        target_routes: dict[str, str] | None = None,
        approval_webhook_url: str | None = None,
        timeout_seconds: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.target_routes = target_routes or {}
        self.approval_webhook_url = approval_webhook_url
        self.timeout_seconds = timeout_seconds
        self._client = client
        self._owns_client = client is None

    def _get_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        return httpx.Client(timeout=self.timeout_seconds)

    def close(self) -> None:
        if self._owns_client and self._client is not None:
            self._client.close()

    def resolve_target_url(self, target_system: str, action: str) -> str | None:
        """Resolve exact 'target_system:action' route first, then fallback to 'target_system'."""
        action_key = f"{target_system}:{action}"
        if action_key in self.target_routes:
            return self.target_routes[action_key]
        return self.target_routes.get(target_system)

    def can_execute(self, decision: DecisionOutcome, status: ActionStatus) -> bool:
        if decision == DecisionOutcome.DENY or status == ActionStatus.BLOCKED:
            return False
        if status == ActionStatus.PENDING_APPROVAL or status == ActionStatus.REJECTED:
            return False
        return decision == DecisionOutcome.ALLOW or status == ActionStatus.APPROVED

    def execute_action(
        self,
        request: ActionRequest,
        decision: PolicyDecision,
    ) -> ExecutionResult:
        if not self.can_execute(decision.decision, decision.status):
            return ExecutionResult(
                executed=False,
                error=f"Action not eligible for execution (decision={decision.decision.value}, status={decision.status.value}).",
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
        headers = {
            "Content-Type": "application/json",
            "Idempotency-Key": request.request_id,
            "X-Bouncer-Request-Id": request.request_id,
            "X-Bouncer-Decision": decision.decision.value,
        }

        client = self._get_client()
        try:
            response = client.post(target_url, json=outbound_payload, headers=headers)
            response.raise_for_status()
            try:
                parsed_body: Any = response.json()
            except ValueError:
                parsed_body = response.text

            return ExecutionResult(
                executed=True,
                target_url=target_url,
                status_code=response.status_code,
                response_body=parsed_body,
            )
        except httpx.HTTPError as exc:
            status_code = exc.response.status_code if getattr(exc, "response", None) is not None else None
            return ExecutionResult(
                executed=False,
                target_url=target_url,
                status_code=status_code,
                error=str(exc),
            )
        finally:
            if self._owns_client:
                client.close()

    def notify_hold(
        self,
        request: ActionRequest,
        decision: PolicyDecision,
    ) -> NotificationResult:
        if decision.decision != DecisionOutcome.HOLD:
            return NotificationResult(
                sent=False,
                error=f"Notification skipped because decision is '{decision.decision.value}', not HOLD.",
            )

        if not self.approval_webhook_url:
            return NotificationResult(
                sent=False,
                error="No approval_webhook_url configured.",
            )

        rule_reasons = [rule.reason for rule in decision.matched_rules]
        webhook_payload = {
            "event": "bouncer.approval_required",
            "request_id": request.request_id,
            "actor_id": request.actor_id,
            "action": request.action,
            "target_system": request.target_system,
            "payload": request.payload,
            "matched_rules": [rule.model_dump(mode="json") for rule in decision.matched_rules],
            "reasons": rule_reasons,
            "text": (
                f"[Safety Bouncer HOLD] Action '{request.action}' ({request.request_id}) "
                f"by '{request.actor_id}' requires approval: {'; '.join(rule_reasons)}"
            ),
        }

        client = self._get_client()
        try:
            response = client.post(self.approval_webhook_url, json=webhook_payload)
            response.raise_for_status()
            return NotificationResult(
                sent=True,
                webhook_url=self.approval_webhook_url,
                status_code=response.status_code,
            )
        except httpx.HTTPError as exc:
            status_code = exc.response.status_code if getattr(exc, "response", None) is not None else None
            return NotificationResult(
                sent=False,
                webhook_url=self.approval_webhook_url,
                status_code=status_code,
                error=str(exc),
            )
        finally:
            if self._owns_client:
                client.close()