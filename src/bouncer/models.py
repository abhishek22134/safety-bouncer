from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field, field_validator


class DecisionOutcome(str, Enum):
    ALLOW = "ALLOW"
    HOLD = "HOLD"
    DENY = "DENY"


class ActionStatus(str, Enum):
    COMPLETED = "COMPLETED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    BLOCKED = "BLOCKED"


class ComparisonOperator(str, Enum):
    EQ = "eq"
    NE = "ne"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"


class MetricName(str, Enum):
    COUNT_LAST_1H = "count_last_1h"
    SUM_AMOUNT_LAST_1H = "sum_amount_last_1h"


class MetricScope(str, Enum):
    ACTOR_ID = "actor_id"
    RECIPIENT_ID = "recipient_id"


class RefundPayload(BaseModel):
    amount: float = Field(..., gt=0, description="Transaction or refund amount")
    currency: str = Field(..., min_length=3, max_length=3, description="ISO 4217 currency code")
    recipient_id: str = Field(..., min_length=1)
    is_new_recipient: bool = False
    reason: str = Field(..., min_length=1)

    @field_validator("currency")
    @classmethod
    def normalize_currency(cls, value: str) -> str:
        return value.upper()


class ActionRequest(BaseModel):
    request_id: str = Field(..., min_length=1)
    actor_id: str = Field(..., min_length=1)
    action: str = Field(..., min_length=1)
    target_system: str = Field(..., min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def get_field(self, dotted_path: str) -> Any:
        parts = dotted_path.split(".")
        current: Any = self
        for part in parts:
            if isinstance(current, dict):
                if part not in current:
                    return None
                current = current[part]
            else:
                if not hasattr(current, part):
                    return None
                current = getattr(current, part)
        return current


class ActivitySnapshot(BaseModel):
    actor_count_last_1h: int = 0
    actor_sum_amount_last_1h: float = 0.0
    recipient_count_last_1h: int = 0


class PolicyRuleConfig(BaseModel):
    name: str
    reason: str
    field: str | None = None
    metric: MetricName | None = None
    scope: MetricScope | None = None
    operator: ComparisonOperator | None = None
    value: Any = None
    description: str | None = None


class ActionPolicyConfig(BaseModel):
    deny_rules: list[PolicyRuleConfig] = Field(default_factory=list)
    hold_rules: list[PolicyRuleConfig] = Field(default_factory=list)
    allow_rules: list[PolicyRuleConfig] = Field(default_factory=list)


class PolicyBundle(BaseModel):
    version: int = 1
    default_decision: DecisionOutcome = DecisionOutcome.ALLOW
    actions: dict[str, ActionPolicyConfig] = Field(default_factory=dict)


class MatchedRule(BaseModel):
    rule_name: str
    outcome: DecisionOutcome
    reason: str
    observed_value: Any = None
    threshold_value: Any = None


class PolicyDecision(BaseModel):
    request_id: str
    action: str
    decision: DecisionOutcome
    status: ActionStatus
    matched_rules: list[MatchedRule] = Field(default_factory=list)
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def reason_summary(self) -> str:
        if not self.matched_rules:
            return "No policy rules matched; applied default decision."
        return "; ".join(rule.reason for rule in self.matched_rules)