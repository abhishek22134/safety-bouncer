import json
from pathlib import Path
from typing import Any
from fastapi.testclient import TestClient
import httpx
import pytest

from bouncer.api import create_app
from bouncer.executor import ActionExecutor

import shutil


class _FakeResponse:
    def __init__(self, status_code: int = 200, text: str = '{"ok":true}') -> None:
        self.status_code = status_code
        self.text = text

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"HTTP {self.status_code}",
                request=httpx.Request("POST", "https://downstream.example.com/refunds"),
                response=httpx.Response(self.status_code),
            )

    def json(self) -> Any:
        return json.loads(self.text)


def _build_test_client(
    tmp_path: Path,
    calls: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    status_code: int = 200,
) -> TestClient:
    policy_file = tmp_path / "policies.yaml"
    shutil.copyfile(Path("rules/policies.yaml"), policy_file)
    policy_file.write_text(
        """version: 1
actions:
  refund.create:
    deny_rules: []
    hold_rules:
      - name: amount_requires_approval
        field: payload.amount
        operator: gt
        value: 100
        reason: Refund over $100 requires approval
    default_decision: ALLOW
""",
        encoding="utf-8",
    )
    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def post(self, url: str, **kwargs: Any) -> _FakeResponse:
            calls.append({"url": url, "kwargs": kwargs})
            return _FakeResponse(status_code=status_code)

        def close(self) -> None:
            pass

    monkeypatch.setattr(httpx, "Client", _FakeClient)

    executor = ActionExecutor(
        target_routes={"billing-api": "https://downstream.example.com/refunds"},
    )
    app = create_app(
        policy_path=policy_file,
        db_path=tmp_path / "bouncer.db",
        target_routes={"billing-api": "https://downstream.example.com/refunds"},
        executor=executor,
        api_key="test-key",
    )
    return TestClient(app)


def _refund_payload(request_id: str, amount: float = 25.0) -> dict[str, Any]:
    return {
        "request_id": request_id,
        "actor_id": "agent_1",
        "action": "refund.create",
        "target_system": "billing-api",
        "payload": {
            "amount": amount,
            "currency": "USD",
            "recipient_id": "cust_100",
            "is_new_recipient": False,
            "reason": "Order adjustment",
        },
    }


def test_duplicate_evaluate_is_idempotent_and_executes_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    headers = {"X-API-Key": "test-key"}
    body = _refund_payload("req_idem_allow", amount=25.0)

    with _build_test_client(tmp_path, calls, monkeypatch) as client:
        first = client.post("/v1/actions/evaluate", json=body, headers=headers)
        second = client.post("/v1/actions/evaluate", json=body, headers=headers)

    assert first.status_code == 201
    assert second.status_code == 200
    assert first.json()["decision"]["decision"] == "ALLOW"
    assert second.json()["decision"]["decision"] == "ALLOW"
    assert first.json()["record"]["request_id"] == second.json()["record"]["request_id"]
    assert len(calls) == 1


def test_conflicting_payload_same_request_id_returns_409(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    headers = {"X-API-Key": "test-key"}

    with _build_test_client(tmp_path, calls, monkeypatch) as client:
        first = client.post(
            "/v1/actions/evaluate",
            json=_refund_payload("req_idem_conflict", amount=25.0),
            headers=headers,
        )
        second = client.post(
            "/v1/actions/evaluate",
            json=_refund_payload("req_idem_conflict", amount=40.0),
            headers=headers,
        )

    assert first.status_code == 201
    assert second.status_code == 409


def test_duplicate_decide_on_resolved_hold_returns_409(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    headers = {"X-API-Key": "test-key"}

    with _build_test_client(tmp_path, calls, monkeypatch) as client:
        held = client.post(
            "/v1/actions/evaluate",
            json=_refund_payload("req_hold_dup_decide", amount=120.0),
            headers=headers,
        )
        assert held.status_code == 201
        assert held.json()["decision"]["decision"] == "HOLD"
        assert len(calls) == 0

        decide_payload = {
            "approve": True,
            "reviewed_by": "lead@example.com",
            "review_note": "Approved",
        }
        first_decide = client.post(
            "/v1/approvals/req_hold_dup_decide/decide",
            json=decide_payload,
            headers=headers,
        )
        second_decide = client.post(
            "/v1/approvals/req_hold_dup_decide/decide",
            json=decide_payload,
            headers=headers,
        )

    assert first_decide.status_code == 200
    assert second_decide.status_code == 409
    assert len(calls) == 1