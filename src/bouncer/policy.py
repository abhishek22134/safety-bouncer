from pathlib import Path
from typing import Any
import yaml

from .models import (
    ActionPolicyConfig,
    ActionRequest,
    ActionStatus,
    ActivitySnapshot,
    ComparisonOperator,
    DecisionOutcome,
    MatchedRule,
    MetricName,
    MetricScope,
    PolicyBundle,
    PolicyDecision,
    PolicyRuleConfig,
)


class PolicyValidationError(ValueError):
    """Raised when a policy bundle contains invalid or ambiguous rule definitions."""


_NUMERIC_OPERATORS = {
    ComparisonOperator.GT,
    ComparisonOperator.GTE,
    ComparisonOperator.LT,
    ComparisonOperator.LTE,
}


def validate_policy_bundle(bundle: PolicyBundle) -> PolicyBundle:
    if bundle.version < 1:
        raise PolicyValidationError("Policy bundle version must be >= 1.")

    for action_name, action_cfg in bundle.actions.items():
        all_rules = [
            ("deny", rule) for rule in action_cfg.deny_rules
        ] + [
            ("hold", rule) for rule in action_cfg.hold_rules
        ]
        for bucket, rule in all_rules:
            has_field = rule.field is not None
            has_metric = rule.metric is not None

            if has_field and has_metric:
                raise PolicyValidationError(
                    f"Action '{action_name}' {bucket} rule '{rule.name}' cannot specify both 'field' and 'metric'."
                )
            if not has_field and not has_metric:
                raise PolicyValidationError(
                    f"Action '{action_name}' {bucket} rule '{rule.name}' must specify either 'field' or 'metric'."
                )
            if has_metric and rule.scope is None:
                raise PolicyValidationError(
                    f"Action '{action_name}' {bucket} rule '{rule.name}' using metric '{rule.metric}' requires 'scope'."
                )
            if rule.operator in _NUMERIC_OPERATORS:
                if isinstance(rule.value, bool) or not isinstance(rule.value, (int, float)):
                    raise PolicyValidationError(
                        f"Action '{action_name}' {bucket} rule '{rule.name}' uses numeric operator '{rule.operator.value}' with non-numeric value {rule.value!r}."
                    )

    return bundle


def load_policy_bundle(path: str | Path) -> PolicyBundle:
    policy_path = Path(path)
    with policy_path.open("r", encoding="utf-8") as handle:
        raw_data = yaml.safe_load(handle) or {}
    bundle = PolicyBundle.model_validate(raw_data)
    return validate_policy_bundle(bundle)


def _compare(actual: Any, operator: ComparisonOperator, expected: Any) -> bool:
    if actual is None:
        return False

    if operator == ComparisonOperator.EQ:
        return actual == expected
    if operator == ComparisonOperator.NE:
        return actual != expected

    if isinstance(actual, bool) or not isinstance(actual, (int, float)):
        return False
    if isinstance(expected, bool) or not isinstance(expected, (int, float)):
        return False

    if operator == ComparisonOperator.GT:
        return actual > expected
    if operator == ComparisonOperator.GTE:
        return actual >= expected
    if operator == ComparisonOperator.LT:
        return actual < expected
    if operator == ComparisonOperator.LTE:
        return actual <= expected

    return False


def _resolve_metric_value(rule: PolicyRuleConfig, snapshot: ActivitySnapshot) -> Any:
    if rule.metric == MetricName.COUNT_LAST_1H and rule.scope == MetricScope.ACTOR_ID:
        return snapshot.actor_count_last_1h
    if rule.metric == MetricName.SUM_AMOUNT_LAST_1H and rule.scope == MetricScope.ACTOR_ID:
        return snapshot.actor_sum_amount_last_1h
    if rule.metric == MetricName.COUNT_LAST_1H and rule.scope == MetricScope.RECIPIENT_ID:
        return snapshot.recipient_count_last_1h
    return None


def _evaluate_rule(
    rule: PolicyRuleConfig,
    request: ActionRequest,
    snapshot: ActivitySnapshot,
    outcome: DecisionOutcome,
) -> MatchedRule | None:
    if rule.operator is None:
        return None

    if rule.metric is not None:
        actual = _resolve_metric_value(rule, snapshot)
    elif rule.field is not None:
        actual = request.get_field(rule.field)
    else:
        return None

    if _compare(actual, rule.operator, rule.value):
        return MatchedRule(
            rule_name=rule.name,
            outcome=outcome,
            reason=rule.reason,
            observed_value=actual,
            threshold_value=rule.value,
        )
    return None


class PolicyEngine:
    def __init__(self, bundle: PolicyBundle) -> None:
        self.bundle = bundle

    @classmethod
    def from_yaml(cls, path: str | Path) -> "PolicyEngine":
        return cls(load_policy_bundle(path))

    def evaluate(
        self,
        request: ActionRequest,
        snapshot: ActivitySnapshot | None = None,
    ) -> PolicyDecision:
        activity = snapshot or ActivitySnapshot()
        action_policy: ActionPolicyConfig | None = self.bundle.actions.get(request.action)

        if action_policy is None:
            decision = self.bundle.default_decision
            return PolicyDecision(
                request_id=request.request_id,
                action=request.action,
                decision=decision,
                status=self._decision_to_status(decision),
                matched_rules=[],
            )

        deny_matches = [
            match
            for rule in action_policy.deny_rules
            if (match := _evaluate_rule(rule, request, activity, DecisionOutcome.DENY)) is not None
        ]
        if deny_matches:
            return PolicyDecision(
                request_id=request.request_id,
                action=request.action,
                decision=DecisionOutcome.DENY,
                status=ActionStatus.BLOCKED,
                matched_rules=deny_matches,
            )

        hold_matches = [
            match
            for rule in action_policy.hold_rules
            if (match := _evaluate_rule(rule, request, activity, DecisionOutcome.HOLD)) is not None
        ]
        if hold_matches:
            return PolicyDecision(
                request_id=request.request_id,
                action=request.action,
                decision=DecisionOutcome.HOLD,
                status=ActionStatus.PENDING_APPROVAL,
                matched_rules=hold_matches,
            )

        return PolicyDecision(
            request_id=request.request_id,
            action=request.action,
            decision=DecisionOutcome.ALLOW,
            status=ActionStatus.COMPLETED,
            matched_rules=[],
        )

    @staticmethod
    def _decision_to_status(decision: DecisionOutcome) -> ActionStatus:
        if decision == DecisionOutcome.DENY:
            return ActionStatus.BLOCKED
        if decision == DecisionOutcome.HOLD:
            return ActionStatus.PENDING_APPROVAL
        return ActionStatus.COMPLETED