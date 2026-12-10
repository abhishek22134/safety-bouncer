from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
import yaml

from .db import AuditStore, DuplicateRequestError, canonical_request_fingerprint
from .executor import ActionExecutor, ExecutionResult, NotificationResult
from .models import ActionRequest, ActionStatus, DecisionOutcome, PolicyDecision
from .policy import PolicyEngine, PolicyValidationError

DEFAULT_POLICY_PATH = Path("rules/policies.yaml")
DEFAULT_DB_PATH = Path("data/bouncer.db")
API_KEY_ENV_VAR = "BOUNCER_API_KEY"
POLICY_PATH_ENV_VAR = "BOUNCER_POLICY_PATH"
DB_PATH_ENV_VAR = "BOUNCER_DB_PATH"
TARGET_ROUTES_ENV_VAR = "BOUNCER_TARGET_ROUTES"
APPROVAL_WEBHOOK_ENV_VAR = "BOUNCER_APPROVAL_WEBHOOK_URL"


def _matches_existing_request(existing: dict[str, Any], incoming: ActionRequest) -> bool:
    incoming_hash = canonical_request_fingerprint(incoming)
    stored_hash = existing.get("request_hash")
    if stored_hash:
        return hmac.compare_digest(stored_hash, incoming_hash)

    # Fallback for rows created before request_hash existed
    legacy_canonical = {
        "request_id": existing["request_id"],
        "actor_id": existing["actor_id"],
        "action": existing["action"],
        "target_system": existing["target_system"],
        "payload": existing.get("payload") or {},
    }
    serialized = json.dumps(legacy_canonical, sort_keys=True, separators=(",", ":"), default=str)
    legacy_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy_hash, incoming_hash)


def _record_to_execution_result(record: dict[str, Any]) -> ExecutionResult | None:
    if (
        record.get("executed_at") is None
        and record.get("execution_target_url") is None
        and record.get("execution_error") is None
    ):
        return None
    raw_exec_at = record.get("executed_at")
    parsed_exec_at = (
        datetime.fromisoformat(raw_exec_at)
        if raw_exec_at
        else datetime.now(timezone.utc)
    )
    if parsed_exec_at.tzinfo is None:
        parsed_exec_at = parsed_exec_at.replace(tzinfo=timezone.utc)
    return ExecutionResult(
        executed=bool(record.get("executed", False)),
        target_url=record.get("execution_target_url"),
        status_code=record.get("execution_status_code"),
        error=record.get("execution_error"),
        executed_at=parsed_exec_at,
    )


def _load_target_routes_from_env() -> dict[str, str]:
    raw = os.getenv(TARGET_ROUTES_ENV_VAR, "").strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"{TARGET_ROUTES_ENV_VAR} must be a JSON object mapping target_system to URL.")
    return {str(k): str(v) for k, v in parsed.items()}


class EvaluateResponse(BaseModel):
    decision: PolicyDecision
    record: dict[str, Any]
    execution: ExecutionResult | None = None
    notification: NotificationResult | None = None


class ApprovalDecisionInput(BaseModel):
    approve: bool
    reviewed_by: str = Field(..., min_length=1, description="Reviewer identifier or email")
    review_note: str | None = Field(default=None, max_length=500)


class ApprovalDecisionResponse(BaseModel):
    record: dict[str, Any]
    execution: ExecutionResult | None = None


def _record_to_action_request(record: dict[str, Any]) -> ActionRequest:
    raw_ts = record["request_timestamp"]
    parsed_ts = datetime.fromisoformat(raw_ts)
    if parsed_ts.tzinfo is None:
        parsed_ts = parsed_ts.replace(tzinfo=timezone.utc)
    return ActionRequest(
        request_id=record["request_id"],
        actor_id=record["actor_id"],
        action=record["action"],
        target_system=record["target_system"],
        payload=record.get("payload") or {},
        timestamp=parsed_ts,
    )


def _record_to_policy_decision(record: dict[str, Any]) -> PolicyDecision:
    raw_eval = record["evaluated_at"]
    parsed_eval = datetime.fromisoformat(raw_eval)
    if parsed_eval.tzinfo is None:
        parsed_eval = parsed_eval.replace(tzinfo=timezone.utc)
    return PolicyDecision.model_validate(
        {
            "request_id": record["request_id"],
            "action": record["action"],
            "decision": record["decision"],
            "status": record["status"],
            "matched_rules": record.get("matched_rules") or [],
            "evaluated_at": parsed_eval,
        }
    )


def verify_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    expected_key: str | None = getattr(request.app.state, "api_key", None)
    if not expected_key:
        return
    if not x_api_key or not hmac.compare_digest(x_api_key, expected_key):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing X-API-Key header.",
        )


def create_app(
    policy_path: str | Path | None = None,
    db_path: str | Path | None = None,
    target_routes: dict[str, str] | None = None,
    approval_webhook_url: str | None = None,
    executor: ActionExecutor | None = None,
    api_key: str | None = None,
) -> FastAPI:
    resolved_policy_path = Path(
        policy_path if policy_path is not None else os.getenv(POLICY_PATH_ENV_VAR, str(DEFAULT_POLICY_PATH))
    )
    resolved_db_path = Path(
        db_path if db_path is not None else os.getenv(DB_PATH_ENV_VAR, str(DEFAULT_DB_PATH))
    )
    resolved_target_routes = (
        target_routes if target_routes is not None else _load_target_routes_from_env()
    )
    resolved_webhook_url = (
        approval_webhook_url
        if approval_webhook_url is not None
        else os.getenv(APPROVAL_WEBHOOK_ENV_VAR)
    )
    resolved_api_key = api_key if api_key is not None else os.getenv(API_KEY_ENV_VAR)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        resolved_db_path.parent.mkdir(parents=True, exist_ok=True)
        app.state.policy_engine = PolicyEngine.from_yaml(resolved_policy_path)
        app.state.audit_store = AuditStore(db_path=resolved_db_path)
        app.state.api_key = resolved_api_key
        app.state.policy_path = resolved_policy_path
        app.state.executor = executor or ActionExecutor(
            target_routes=resolved_target_routes,
            approval_webhook_url=resolved_webhook_url,
        )
        try:
            yield
        finally:
            if executor is None:
                app.state.executor.close()

    app = FastAPI(
        title="Safety Bouncer API",
        version="0.3.0",
        description="Deterministic policy guardrails, velocity checks, human approvals, and persisted action execution.",
        lifespan=lifespan,
    )

    @app.get("/health")
    def health(request: Request) -> dict[str, Any]:
        engine: PolicyEngine = request.app.state.policy_engine
        return {
            "status": "ok",
            "policy_version": engine.bundle.version,
            "configured_actions": sorted(engine.bundle.actions.keys()),
            "auth_enabled": bool(getattr(request.app.state, "api_key", None)),
        }

    @app.post(
        "/v1/actions/evaluate",
        response_model=EvaluateResponse,
        status_code=201,
        dependencies=[Depends(verify_api_key)],
    )
    def evaluate_action(
        action_req: ActionRequest,
        request: Request,
        response: Response,
    ) -> EvaluateResponse:
        engine: PolicyEngine = request.app.state.policy_engine
        store: AuditStore = request.app.state.audit_store
        exec_client: ActionExecutor = request.app.state.executor

        existing = store.get_record(action_req.request_id)
        if existing is not None:
            if not _matches_existing_request(existing, action_req):
                raise HTTPException(
                    status_code=409,
                    detail=f"request_id '{action_req.request_id}' already exists with a different request payload.",
                )
            response.status_code = 200
            return EvaluateResponse(
                decision=_record_to_policy_decision(existing),
                record=existing,
                execution=_record_to_execution_result(existing),
                notification=None,
            )

        raw_recipient = action_req.get_field("payload.recipient_id")
        recipient_id = str(raw_recipient) if raw_recipient is not None else None

        snapshot = store.get_activity_snapshot(
            actor_id=action_req.actor_id,
            recipient_id=recipient_id,
            reference_time=action_req.timestamp,
        )
        decision = engine.evaluate(action_req, snapshot=snapshot)

        try:
            store.record_evaluation(action_req, decision)
        except DuplicateRequestError:
            raced = store.get_record(action_req.request_id)
            if raced is not None and _matches_existing_request(raced, action_req):
                response.status_code = 200
                return EvaluateResponse(
                    decision=_record_to_policy_decision(raced),
                    record=raced,
                    execution=_record_to_execution_result(raced),
                    notification=None,
                )
            raise HTTPException(
                status_code=409,
                detail=f"Duplicate request_id '{action_req.request_id}' already exists in audit log.",
            )

        execution_result: ExecutionResult | None = None
        notification_result: NotificationResult | None = None

        if decision.decision == DecisionOutcome.ALLOW:
            execution_result = exec_client.execute_action(action_req, decision)
            store.record_execution(action_req.request_id, execution_result)
        elif decision.decision == DecisionOutcome.HOLD:
            notification_result = exec_client.notify_hold(action_req, decision)

        stored_record = store.get_record(action_req.request_id)
        if stored_record is None:
            raise HTTPException(status_code=500, detail="Failed to persist evaluation record.")

        return EvaluateResponse(
            decision=decision,
            record=stored_record,
            execution=execution_result,
            notification=notification_result,
        )

    @app.get(
        "/v1/approvals/pending",
        dependencies=[Depends(verify_api_key)],
    )
    def list_pending_approvals(request: Request) -> dict[str, Any]:
        store: AuditStore = request.app.state.audit_store
        items = store.list_pending_approvals()
        return {"count": len(items), "items": items}

    @app.get(
        "/v1/actions/{request_id}",
        dependencies=[Depends(verify_api_key)],
    )
    def get_action_audit(request_id: str, request: Request) -> dict[str, Any]:
        store: AuditStore = request.app.state.audit_store
        record = store.get_record(request_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Request '{request_id}' not found.")
        return record

    @app.post(
        "/v1/approvals/{request_id}/decide",
        response_model=ApprovalDecisionResponse,
        dependencies=[Depends(verify_api_key)],
    )
    def decide_approval(
        request_id: str,
        body: ApprovalDecisionInput,
        request: Request,
    ) -> ApprovalDecisionResponse:
        store: AuditStore = request.app.state.audit_store
        exec_client: ActionExecutor = request.app.state.executor
        existing = store.get_record(request_id)

        if existing is None:
            raise HTTPException(status_code=404, detail=f"Request '{request_id}' not found.")

        if existing["decision"] != DecisionOutcome.HOLD.value:
            raise HTTPException(
                status_code=409,
                detail=f"Request '{request_id}' has decision '{existing['decision']}' and is not on HOLD.",
            )

        if existing["status"] != ActionStatus.PENDING_APPROVAL.value:
            raise HTTPException(
                status_code=409,
                detail=f"Request '{request_id}' is already resolved with status '{existing['status']}'.",
            )

        updated = store.resolve_approval(
            request_id,
            approve=body.approve,
            reviewed_by=body.reviewed_by,
            review_note=body.review_note,
        )
        if updated is None:
            raise HTTPException(status_code=409, detail="Approval state could not be updated.")

        execution_result: ExecutionResult | None = None
        if body.approve:
            action_req = _record_to_action_request(updated)
            decision_obj = _record_to_policy_decision(updated)
            execution_result = exec_client.execute_action(action_req, decision_obj)
            updated_after_exec = store.record_execution(request_id, execution_result)
            if updated_after_exec is not None:
                updated = updated_after_exec

        return ApprovalDecisionResponse(record=updated, execution=execution_result)

    @app.get(
        "/v1/approvals/{request_id}/decide",
        dependencies=[Depends(verify_api_key)],
    )
    def decide_approval_via_query(
        request_id: str,
        approve: bool = Query(...),
        reviewed_by: str = Query(..., min_length=1),
        review_note: str | None = Query(default=None, max_length=500),
        request: Request = None,
    ) -> ApprovalDecisionResponse:
        return decide_approval(
            request_id=request_id,
            body=ApprovalDecisionInput(
                approve=approve,
                reviewed_by=reviewed_by,
                review_note=review_note,
            ),
            request=request,
        )

    @app.post(
        "/v1/policies/reload",
        dependencies=[Depends(verify_api_key)],
    )
    def reload_policies(request: Request) -> dict[str, Any]:
        target_path: Path = getattr(request.app.state, "policy_path", resolved_policy_path)
        try:
            new_engine = PolicyEngine.from_yaml(target_path)
        except (OSError, yaml.YAMLError, PolicyValidationError, ValueError) as exc:
            raise HTTPException(
                status_code=422,
                detail=f"Failed to reload policy from '{target_path}': {exc}",
            ) from exc

        request.app.state.policy_engine = new_engine
        return {
            "status": "reloaded",
            "policy_path": str(target_path),
            "policy_version": new_engine.bundle.version,
            "configured_actions": sorted(new_engine.bundle.actions.keys()),
        }

    return app


app = create_app()