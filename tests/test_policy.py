from datetime import datetime, timezone
from bouncer.models import (
    ActionRequest,
    ActionStatus,
    ActivitySnapshot,
    DecisionOutcome,
)
from bouncer.policy import PolicyEngine
from pathlib import Path
from fastapi.testclient import TestClient

from bouncer.api import create_app
from bouncer.executor import ActionExecutor


def _refund_req(request_id: str, amount: float = 75.0) -> dict:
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
            "reason": "Reload test",
        },
    }


def test_hot_reload_updates_policy_without_restart(tmp_path: Path):
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """version: 1
default_decision: ALLOW
actions:
  refund.create:
    deny_rules: []
    hold_rules:
      - name: amount_requires_approval
        field: payload.amount
        operator: gt
        value: 50.0
        reason: "Over 50 holds"
""",
        encoding="utf-8",
    )

    executor = ActionExecutor(target_routes={})
    app = create_app(
        policy_path=policy_file,
        db_path=tmp_path / "bouncer.db",
        executor=executor,
        api_key="test-key",
    )
    headers = {"X-API-Key": "test-key"}

    with TestClient(app) as client:
        first = client.post("/v1/actions/evaluate", json=_refund_req("r1", 75.0), headers=headers)
        assert first.status_code == 201
        assert first.json()["decision"]["decision"] == "HOLD"

        # Raise threshold to 200.0 and reload live
        policy_file.write_text(
            """version: 2
default_decision: ALLOW
actions:
  refund.create:
    deny_rules: []
    hold_rules:
      - name: amount_requires_approval
        field: payload.amount
        operator: gt
        value: 200.0
        reason: "Over 200 holds"
""",
            encoding="utf-8",
        )
        reloaded = client.post("/v1/policies/reload", headers=headers)
        assert reloaded.status_code == 200
        assert reloaded.json()["policy_version"] == 2

        second = client.post("/v1/actions/evaluate", json=_refund_req("r2", 75.0), headers=headers)
        assert second.status_code == 201
        assert second.json()["decision"]["decision"] == "ALLOW"


def test_invalid_reload_preserves_existing_policy(tmp_path: Path):
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """version: 1
default_decision: ALLOW
actions:
  refund.create:
    deny_rules: []
    hold_rules:
      - name: amount_requires_approval
        field: payload.amount
        operator: gt
        value: 50.0
        reason: "Over 50 holds"
""",
        encoding="utf-8",
    )

    executor = ActionExecutor(target_routes={})
    app = create_app(
        policy_path=policy_file,
        db_path=tmp_path / "bouncer.db",
        executor=executor,
        api_key="test-key",
    )
    headers = {"X-API-Key": "test-key"}

    with TestClient(app) as client:
        # Write invalid policy (both field and metric set)
        policy_file.write_text(
            """version: 2
default_decision: ALLOW
actions:
  refund.create:
    deny_rules: []
    hold_rules:
      - name: broken_rule
        field: payload.amount
        metric: count_last_1h
        scope: actor_id
        operator: gt
        value: 5
        reason: "Invalid rule"
""",
            encoding="utf-8",
        )

        bad_reload = client.post("/v1/policies/reload", headers=headers)
        assert bad_reload.status_code == 422

        # Existing v1 policy should still be active
        check = client.post("/v1/actions/evaluate", json=_refund_req("r_still_v1", 75.0), headers=headers)
        assert check.status_code == 201
        assert check.json()["decision"]["decision"] == "HOLD"

def _make_request(
    *,
    request_id: str = "req_1",
    actor_id: str = "agent_1",
    amount: float = 20.0,
    recipient_id: str = "cust_100",
    is_new_recipient: bool = False,
    action: str = "refund.create",
) -> ActionRequest:
    return ActionRequest(
        request_id=request_id,
        actor_id=actor_id,
        action=action,
        target_system="billing-api",
        payload={
            "amount": amount,
            "currency": "USD",
            "recipient_id": recipient_id,
            "is_new_recipient": is_new_recipient,
            "reason": "Test refund",
        },
        timestamp=datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc),
    )


def test_small_existing_recipient_allowed() -> None:
    engine = PolicyEngine.from_yaml("rules/policies.yaml")
    req = _make_request(amount=25.0, is_new_recipient=False)

    decision = engine.evaluate(req, ActivitySnapshot())

    assert decision.decision == DecisionOutcome.ALLOW
    assert decision.status == ActionStatus.COMPLETED
    assert decision.matched_rules == []


def test_amount_over_50_holds_for_approval() -> None:
    engine = PolicyEngine.from_yaml("rules/policies.yaml")
    req = _make_request(amount=120.0)

    decision = engine.evaluate(req, ActivitySnapshot())

    assert decision.decision == DecisionOutcome.HOLD
    assert decision.status == ActionStatus.PENDING_APPROVAL
    assert [r.rule_name for r in decision.matched_rules] == ["amount_requires_approval"]


def test_new_recipient_holds_even_for_small_amount() -> None:
    engine = PolicyEngine.from_yaml("rules/policies.yaml")
    req = _make_request(amount=15.0, is_new_recipient=True)

    decision = engine.evaluate(req, ActivitySnapshot())

    assert decision.decision == DecisionOutcome.HOLD
    assert decision.status == ActionStatus.PENDING_APPROVAL
    assert [r.rule_name for r in decision.matched_rules] == [
        "new_recipient_requires_approval"
    ]


def test_deny_overrides_hold_when_both_match() -> None:
    engine = PolicyEngine.from_yaml("rules/policies.yaml")
    req = _make_request(amount=7500.0, is_new_recipient=True)

    decision = engine.evaluate(req, ActivitySnapshot())

    assert decision.decision == DecisionOutcome.DENY
    assert decision.status == ActionStatus.BLOCKED
    assert [r.rule_name for r in decision.matched_rules] == ["amount_exceeds_hard_cap"]


def test_hourly_velocity_cap_denies_request() -> None:
    engine = PolicyEngine.from_yaml("rules/policies.yaml")
    req = _make_request(amount=20.0)
    snapshot = ActivitySnapshot(actor_count_last_1h=26)

    decision = engine.evaluate(req, snapshot)

    assert decision.decision == DecisionOutcome.DENY
    assert decision.status == ActionStatus.BLOCKED
    assert [r.rule_name for r in decision.matched_rules] == ["hourly_count_exceeds_cap"]

def _make_subscription_cancel_request(
    *,
    request_id: str = "req_sub_1",
    actor_id: str = "agent_1",
    billing_cycle: str = "monthly",
    remaining_value: float = 49.0,
    is_locked_contract: bool = False,
) -> ActionRequest:
    return ActionRequest(
        request_id=request_id,
        actor_id=actor_id,
        action="subscription.cancel",
        target_system="billing-api",
        payload={
            "subscription_id": "sub_100",
            "billing_cycle": billing_cycle,
            "remaining_value": remaining_value,
            "is_locked_contract": is_locked_contract,
            "reason": "Customer requested cancellation",
        },
        timestamp=datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc),
    )


def test_standard_monthly_low_value_subscription_cancel_allowed() -> None:
    engine = PolicyEngine.from_yaml("rules/policies.yaml")
    req = _make_subscription_cancel_request(billing_cycle="monthly", remaining_value=30.0)

    decision = engine.evaluate(req, ActivitySnapshot())

    assert decision.decision == DecisionOutcome.ALLOW
    assert decision.status == ActionStatus.COMPLETED
    assert decision.matched_rules == []


def test_annual_or_high_value_subscription_cancel_holds() -> None:
    engine = PolicyEngine.from_yaml("rules/policies.yaml")
    req = _make_subscription_cancel_request(billing_cycle="annual", remaining_value=120.0)

    decision = engine.evaluate(req, ActivitySnapshot())

    assert decision.decision == DecisionOutcome.HOLD
    assert decision.status == ActionStatus.PENDING_APPROVAL
    assert [r.rule_name for r in decision.matched_rules] == [
        "annual_plan_cancellation_requires_approval"
    ]


def test_locked_contract_subscription_cancel_denied() -> None:
    engine = PolicyEngine.from_yaml("rules/policies.yaml")
    req = _make_subscription_cancel_request(
        billing_cycle="annual",
        remaining_value=900.0,
        is_locked_contract=True,
    )

    decision = engine.evaluate(req, ActivitySnapshot())

    assert decision.decision == DecisionOutcome.DENY
    assert decision.status == ActionStatus.BLOCKED
    assert [r.rule_name for r in decision.matched_rules] == [
        "enterprise_contract_lock_requires_escalated_override"
    ]