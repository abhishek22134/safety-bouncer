from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest

from bouncer.api import create_app
from bouncer.db import AuditStore
from bouncer.executor import ActionExecutor, sign_webhook_payload
from bouncer.models import ActionRequest, ActionStatus, DecisionOutcome, PolicyDecision


class _RecordingResponse:
    def __init__(self, status_code: int = 200, text: str = '{"ok":true}') -> None:
        self.status_code = status_code
        self.text = text

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self) -> Any:
        return json.loads(self.text)


class _RecordingClient:
    def __init__(self) -> None:
        self.requests: list[tuple[str, bytes, dict[str, str]]] = []

    def post(
        self,
        url: str,
        *,
        json: dict[str, Any] | None = None,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> _RecordingResponse:
        raw = (
            content
            if content is not None
            else __import__("json").dumps(json or {}).encode("utf-8")
        )
        self.requests.append((url, raw, dict(headers or {})))
        return _RecordingResponse(200)

    def close(self) -> None:
        pass


def test_target_auth_headers_attached_on_execution() -> None:
    client = _RecordingClient()
    executor = ActionExecutor(
        target_routes={"billing-api": "https://billing.example.com/refunds"},
        target_auth_headers={"billing-api": {"Authorization": "Bearer secret-billing-token"}},
        http_client=client,
    )
    req = ActionRequest(
        request_id="req_auth_1",
        actor_id="agent_1",
        action="refund.create",
        target_system="billing-api",
        payload={"amount": 20.0},
        timestamp=datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc),
    )
    decision = PolicyDecision(
        request_id="req_auth_1",
        action="refund.create",
        decision=DecisionOutcome.ALLOW,
        status=ActionStatus.COMPLETED,
        matched_rules=[],
        evaluated_at=datetime(2026, 12, 1, 12, 0, 1, tzinfo=timezone.utc),
    )

    result = executor.execute_action(req, decision)
    assert result.executed is True
    assert len(client.requests) == 1
    _, _, sent_headers = client.requests[0]
    assert sent_headers["Authorization"] == "Bearer secret-billing-token"
    assert sent_headers["Idempotency-Key"] == "req_auth_1"


def test_hold_webhook_includes_valid_hmac_signature() -> None:
    client = _RecordingClient()
    secret = "whsec_test_secret_key"
    executor = ActionExecutor(
        approval_webhook_url="https://hooks.example.com/approvals",
        webhook_secret=secret,
        http_client=client,
    )
    req = ActionRequest(
        request_id="req_wh_1",
        actor_id="agent_1",
        action="refund.create",
        target_system="billing-api",
        payload={"amount": 250.0},
        timestamp=datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc),
    )
    decision = PolicyDecision(
        request_id="req_wh_1",
        action="refund.create",
        decision=DecisionOutcome.HOLD,
        status=ActionStatus.PENDING_APPROVAL,
        matched_rules=[],
        evaluated_at=datetime(2026, 12, 1, 12, 0, 1, tzinfo=timezone.utc),
    )

    notif = executor.notify_hold(req, decision)
    assert notif.sent is True
    assert len(client.requests) == 1
    _, raw_body, sent_headers = client.requests[0]
    expected_sig = sign_webhook_payload(secret, sent_headers["X-Bouncer-Timestamp"], raw_body)
    assert sent_headers["X-Bouncer-Signature"] == expected_sig


def _build_test_client(
    tmp_path: Path,
    captured_calls: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    *,
    api_key: str | None = None,
    downstream_status_code: int = 200,
) -> tuple[TestClient, Path]:
    if api_key is None:
        monkeypatch.delenv("BOUNCER_API_KEY", raising=False)
    else:
        monkeypatch.setenv("BOUNCER_API_KEY", api_key)

    db_path = tmp_path / "test_bouncer.db"

    def handler(httpx_request: httpx.Request) -> httpx.Response:
        body = json.loads(httpx_request.content.decode("utf-8")) if httpx_request.content else None
        captured_calls.append(
            {
                "method": httpx_request.method,
                "url": str(httpx_request.url),
                "headers": dict(httpx_request.headers),
                "body": body,
            }
        )
        if downstream_status_code >= 400:
            return httpx.Response(
                status_code=downstream_status_code,
                json={"error": "downstream_failure"},
            )
        return httpx.Response(
            status_code=downstream_status_code,
            json={"accepted": True, "request_id": (body or {}).get("request_id")},
        )

    transport = httpx.MockTransport(handler)
    mock_http_client = httpx.Client(transport=transport)
    executor = ActionExecutor(
        target_routes={"billing-api": "https://billing.internal/api/refunds"},
        approval_webhook_url="https://hooks.internal/bouncer-hold",
        client=mock_http_client,
    )
    app = create_app(
        policy_path=Path("rules/policies.yaml"),
        db_path=db_path,
        executor=executor,
        api_key=api_key,
    )
    return TestClient(app), db_path


def test_allow_action_forwards_to_target_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    client, db_path = _build_test_client(tmp_path, calls, monkeypatch)
    with client:
        response = client.post(
            "/v1/actions/evaluate",
            json={
                "request_id": "req_allow_1",
                "actor_id": "agent_1",
                "action": "refund.create",
                "target_system": "billing-api",
                "payload": {
                    "amount": 25.0,
                    "currency": "USD",
                    "recipient_id": "cust_100",
                    "is_new_recipient": False,
                    "reason": "Minor shipping overcharge",
                },
            },
        )

    assert response.status_code == 201
    data = response.json()
    assert data["decision"]["decision"] == "ALLOW"
    assert data["execution"]["executed"] is True
    assert data["execution"]["target_url"] == "https://billing.internal/api/refunds"
    assert data["notification"] is None

    store = AuditStore(db_path=db_path)
    stored = store.get_record("req_allow_1")
    assert stored is not None
    assert stored["executed"] is True
    assert stored["execution_target_url"] == "https://billing.internal/api/refunds"
    assert stored["execution_status_code"] == 200
    assert stored["execution_error"] is None
    assert stored["executed_at"] is not None

    assert len(calls) == 1
    assert calls[0]["url"] == "https://billing.internal/api/refunds"
    assert calls[0]["headers"]["idempotency-key"] == "req_allow_1"
    assert calls[0]["body"]["bouncer_decision"] == "ALLOW"


def test_hold_action_notifies_webhook_and_executes_only_after_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    client, db_path = _build_test_client(tmp_path, calls, monkeypatch)
    with client:
        eval_resp = client.post(
            "/v1/actions/evaluate",
            json={
                "request_id": "req_hold_1",
                "actor_id": "agent_1",
                "action": "refund.create",
                "target_system": "billing-api",
                "payload": {
                    "amount": 250.0,
                    "currency": "USD",
                    "recipient_id": "cust_200",
                    "is_new_recipient": False,
                    "reason": "Damaged appliance",
                },
            },
        )

        assert eval_resp.status_code == 201
        eval_data = eval_resp.json()
        assert eval_data["decision"]["decision"] == "HOLD"
        assert eval_data["record"]["status"] == "PENDING_APPROVAL"
        assert eval_data["record"]["executed"] is False
        assert eval_data["execution"] is None
        assert eval_data["notification"]["sent"] is True
        assert len(calls) == 1
        assert calls[0]["url"] == "https://hooks.internal/bouncer-hold"

        approve_resp = client.post(
            "/v1/approvals/req_hold_1/decide",
            json={
                "approve": True,
                "reviewed_by": "ops.lead@company.com",
                "review_note": "Verified return tracking",
            },
        )

        assert approve_resp.status_code == 200
        approve_data = approve_resp.json()
        assert approve_data["record"]["status"] == "APPROVED"
        assert approve_data["record"]["reviewed_by"] == "ops.lead@company.com"
        assert approve_data["record"]["executed"] is True
        assert approve_data["record"]["execution_status_code"] == 200
        assert approve_data["execution"]["executed"] is True
        assert approve_data["execution"]["target_url"] == "https://billing.internal/api/refunds"

        assert len(calls) == 2
        assert calls[1]["url"] == "https://billing.internal/api/refunds"
        assert calls[1]["body"]["bouncer_status"] == "APPROVED"

    store = AuditStore(db_path=db_path)
    stored = store.get_record("req_hold_1")
    assert stored is not None
    assert stored["status"] == "APPROVED"
    assert stored["executed"] is True
    assert stored["execution_target_url"] == "https://billing.internal/api/refunds"
    assert stored["execution_status_code"] == 200
    assert stored["execution_error"] is None
    assert stored["executed_at"] is not None


def test_rejected_and_denied_actions_never_execute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    client, db_path = _build_test_client(tmp_path, calls, monkeypatch)
    with client:
        hold_resp = client.post(
            "/v1/actions/evaluate",
            json={
                "request_id": "req_reject_1",
                "actor_id": "agent_1",
                "action": "refund.create",
                "target_system": "billing-api",
                "payload": {
                    "amount": 150.0,
                    "currency": "USD",
                    "recipient_id": "cust_300",
                    "is_new_recipient": False,
                    "reason": "Disputed claim",
                },
            },
        )
        assert hold_resp.status_code == 201

        reject_resp = client.post(
            "/v1/approvals/req_reject_1/decide",
            json={"approve": False, "reviewed_by": "finance.reviewer@company.com"},
        )
        assert reject_resp.status_code == 200
        assert reject_resp.json()["record"]["status"] == "REJECTED"
        assert reject_resp.json()["record"]["executed"] is False
        assert reject_resp.json()["execution"] is None

        deny_resp = client.post(
            "/v1/actions/evaluate",
            json={
                "request_id": "req_deny_1",
                "actor_id": "agent_1",
                "action": "refund.create",
                "target_system": "billing-api",
                "payload": {
                    "amount": 9000.0,
                    "currency": "USD",
                    "recipient_id": "cust_400",
                    "is_new_recipient": False,
                    "reason": "Over limit",
                },
            },
        )
        assert deny_resp.status_code == 201
        assert deny_resp.json()["decision"]["decision"] == "DENY"
        assert deny_resp.json()["record"]["executed"] is False
        assert deny_resp.json()["execution"] is None

    store = AuditStore(db_path=db_path)
    rejected_rec = store.get_record("req_reject_1")
    denied_rec = store.get_record("req_deny_1")
    assert rejected_rec is not None and rejected_rec["executed"] is False and rejected_rec["execution_status_code"] is None
    assert denied_rec is not None and denied_rec["executed"] is False and denied_rec["execution_status_code"] is None

    assert len(calls) == 1
    assert calls[0]["url"] == "https://hooks.internal/bouncer-hold"


def test_api_key_authentication_enforced_on_v1_routes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    expected_key = "sb_live_test_secret_key"
    client, _ = _build_test_client(tmp_path, calls, monkeypatch, api_key=expected_key)

    payload = {
        "request_id": "req_auth_1",
        "actor_id": "agent_1",
        "action": "refund.create",
        "target_system": "billing-api",
        "payload": {
            "amount": 20.0,
            "currency": "USD",
            "recipient_id": "cust_500",
            "is_new_recipient": False,
            "reason": "Auth check",
        },
    }

    with client:
        health_resp = client.get("/health")
        assert health_resp.status_code == 200
        assert health_resp.json()["auth_enabled"] is True

        missing_key_resp = client.post("/v1/actions/evaluate", json=payload)
        assert missing_key_resp.status_code == 401

        wrong_key_resp = client.post(
            "/v1/actions/evaluate",
            headers={"X-API-Key": "wrong_key"},
            json=payload,
        )
        assert wrong_key_resp.status_code == 401

        valid_key_resp = client.post(
            "/v1/actions/evaluate",
            headers={"X-API-Key": expected_key},
            json=payload,
        )
        assert valid_key_resp.status_code == 201

        assert client.get("/v1/approvals/pending").status_code == 401
        assert client.get("/v1/actions/req_auth_1").status_code == 401
        assert (
            client.get(
                "/v1/approvals/pending",
                headers={"X-API-Key": expected_key},
            ).status_code
            == 200
        )


def test_failed_downstream_execution_persists_error_in_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    client, db_path = _build_test_client(
        tmp_path, calls, monkeypatch, downstream_status_code=503
    )

    with client:
        response = client.post(
            "/v1/actions/evaluate",
            json={
                "request_id": "req_exec_fail_1",
                "actor_id": "agent_1",
                "action": "refund.create",
                "target_system": "billing-api",
                "payload": {
                    "amount": 15.0,
                    "currency": "USD",
                    "recipient_id": "cust_600",
                    "is_new_recipient": False,
                    "reason": "Downstream outage test",
                },
            },
        )

    assert response.status_code == 201
    data = response.json()
    assert data["decision"]["decision"] == "ALLOW"
    assert data["execution"]["executed"] is False
    assert data["execution"]["status_code"] == 503
    assert data["execution"]["error"] is not None

    store = AuditStore(db_path=db_path)
    stored = store.get_record("req_exec_fail_1")
    assert stored is not None
    assert stored["decision"] == "ALLOW"
    assert stored["executed"] is False
    assert stored["execution_target_url"] == "https://billing.internal/api/refunds"
    assert stored["execution_status_code"] == 503
    assert stored["execution_error"] is not None
    assert stored["executed_at"] is not None