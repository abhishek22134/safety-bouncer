# Safety Bouncer

Policy-driven action guardrail and approval proxy for high-stakes API actions (such as billing and refunds). Safety Bouncer deterministically evaluates incoming requests against YAML policies and 1-hour rolling velocity limits, logs a full audit trail in SQLite, routes `HOLD` items through human-in-the-loop approval, and forwards `ALLOW` or `APPROVED` actions downstream with idempotency keys.

---

## Architecture Overview

```text
Caller / Agent
      │
      ▼
FastAPI Guardrail API (src/bouncer/api.py)
  ├── X-API-Key authentication (hmac.compare_digest)
  ├── 1-hour rolling activity snapshot ──► SQLite AuditStore (src/bouncer/db.py)
  ├── Deterministic rule evaluation   ──► PolicyEngine (src/bouncer/policy.py + rules/policies.yaml)
  │
  ├── ALLOW / APPROVED ──► ActionExecutor (src/bouncer/executor.py)
  │                          ├── POST target endpoint with Idempotency-Key
  │                          └── Persist execution status/code/error to SQLite
  ├── HOLD             ──► PENDING_APPROVAL in SQLite + optional HOLD webhook alert
  └── DENY / REJECTED  ──► Blocked / rejected without downstream execution
```

### Core Components

* **Pydantic Models (`src/bouncer/models.py`):** Defines typed contracts for incoming action requests, rolling activity snapshots, rule matches, policy decisions (`ALLOW`, `HOLD`, `DENY`), and lifecycle statuses (`PENDING_APPROVAL`, `APPROVED`, `REJECTED`, `BLOCKED`, `COMPLETED`).
* **Policy Engine (`src/bouncer/policy.py` & `rules/policies.yaml`):** Evaluates `DENY`, `HOLD`, and `ALLOW` rules along with 1-hour actor and recipient velocity limits.
* **SQLite Audit Store (`src/bouncer/db.py`):** Persists every request, policy decision, reviewer resolution, and downstream execution outcome (`executed`, target URL, HTTP status code, error, and execution timestamp).
* **Action Executor (`src/bouncer/executor.py`):** Forwards eligible actions over `httpx` with `Idempotency-Key: <request_id>` and sends webhook notifications when an action is placed on `HOLD`.
* **FastAPI Service (`src/bouncer/api.py`):** Exposes health, evaluation, audit lookup, pending queue, and approval decision endpoints.

---

## Project Structure

```text
safety-bouncer/
├── rules/
│   └── policies.yaml          # Policy definitions and velocity caps
├── src/
│   └── bouncer/
│       ├── __init__.py
│       ├── api.py             # FastAPI routes, auth, and lifecycle wiring
│       ├── db.py              # SQLite schema, migrations, and audit queries
│       ├── executor.py        # Downstream forwarding and HOLD webhook alerts
│       ├── models.py          # Pydantic request, decision, and status models
│       └── policy.py          # Deterministic rule and velocity evaluator
├── tests/
│   ├── test_executor.py       # Execution, HOLD/approval, auth, and DB tests
│   └── test_policy.py         # Policy rule and hourly velocity tests
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

---

## Policy Configuration Guide (`rules/policies.yaml`)

Policies are defined declaratively in `rules/policies.yaml` and loaded at startup via `BOUNCER_POLICY_PATH` (defaults to `rules/policies.yaml`).

Example structure:

```yaml
version: 1
actions:
  refund.create:
    velocity:
      actor_max_count_1h: 10
      actor_max_amount_1h: 1000.0
      recipient_max_count_1h: 3
    deny_rules:
      - name: refund_amount_hard_cap
        field: payload.amount
        op: gt
        value: 5000
        reason: Refund exceeds maximum single-action limit of $5,000
    hold_rules:
      - name: high_value_refund
        field: payload.amount
        op: gt
        value: 50
        reason: Refund over $50 requires human approval
      - name: new_recipient_refund
        field: payload.is_new_recipient
        op: eq
        value: true
        reason: Refund to a new recipient requires human approval
    default_decision: ALLOW
```

### How Evaluation Precedence Works

1. **Velocity & `DENY` Rules:** Hard limits and `DENY` conditions take precedence so over-limit or high-risk requests are blocked immediately (`BLOCKED`) without executing downstream.
2. **`HOLD` Rules:** If no `DENY` triggers and one or more `HOLD` rules match, the request is recorded as `HOLD` / `PENDING_APPROVAL` and (if configured) triggers a webhook alert.
3. **`ALLOW` Fallback:** If no `DENY` or `HOLD` rule matches, the action is allowed and forwarded to the configured target system.

---

## Running Locally (PowerShell + `.venv`)

### 1. Install Dependencies & Run Tests

```powershell
cd C:\Users\abhis\safety-bouncer
.venv\Scripts\Activate.ps1
pip install -r requirements.txt pytest
$env:PYTHONPATH="src"; pytest -v
```

### 2. Start the API Server with Uvicorn

```powershell
$env:PYTHONPATH="src"
$env:BOUNCER_API_KEY="dev-secret-key"
$env:BOUNCER_DB_PATH="data\bouncer.db"
$env:BOUNCER_TARGET_ROUTES='{"billing-api":"[https://httpbin.org/post](https://httpbin.org/post)"}'
uvicorn bouncer.api:app --reload --port 8000
```

---

## PowerShell API Examples

All `/v1/*` endpoints require the `X-API-Key` header whenever `BOUNCER_API_KEY` is configured.

### 1. Health Check

```powershell
Invoke-RestMethod -Uri "[http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)"
```

### 2. Evaluate an `ALLOW` Action

```powershell
Invoke-RestMethod -Method Post -Uri "[http://127.0.0.1:8000/v1/actions/evaluate](http://127.0.0.1:8000/v1/actions/evaluate)" `
  -Headers @{ "X-API-Key" = "dev-secret-key" } `
  -ContentType "application/json" `
  -Body '{
    "request_id": "req_refund_001",
    "actor_id": "agent_billing_1",
    "action": "refund.create",
    "target_system": "billing-api",
    "payload": {
      "amount": 25.0,
      "currency": "USD",
      "recipient_id": "cust_100",
      "is_new_recipient": false,
      "reason": "Shipping overcharge"
    }
  }'
```

### 3. Evaluate a `HOLD` Action & List Pending Approvals

```powershell
Invoke-RestMethod -Method Post -Uri "[http://127.0.0.1:8000/v1/actions/evaluate](http://127.0.0.1:8000/v1/actions/evaluate)" `
  -Headers @{ "X-API-Key" = "dev-secret-key" } `
  -ContentType "application/json" `
  -Body '{
    "request_id": "req_refund_002",
    "actor_id": "agent_billing_1",
    "action": "refund.create",
    "target_system": "billing-api",
    "payload": {
      "amount": 175.0,
      "currency": "USD",
      "recipient_id": "cust_101",
      "is_new_recipient": false,
      "reason": "Damaged item return"
    }
  }'

Invoke-RestMethod -Uri "[http://127.0.0.1:8000/v1/approvals/pending](http://127.0.0.1:8000/v1/approvals/pending)" `
  -Headers @{ "X-API-Key" = "dev-secret-key" }
```

### 4. Approve or Reject a Held Action

```powershell
Invoke-RestMethod -Method Post -Uri "[http://127.0.0.1:8000/v1/approvals/req_refund_002/decide](http://127.0.0.1:8000/v1/approvals/req_refund_002/decide)" `
  -Headers @{ "X-API-Key" = "dev-secret-key" } `
  -ContentType "application/json" `
  -Body '{
    "approve": true,
    "reviewed_by": "ops.lead@company.com",
    "review_note": "Confirmed return receipt"
  }'
```

### 5. Inspect a Stored Audit Record

```powershell
Invoke-RestMethod -Uri "[http://127.0.0.1:8000/v1/actions/req_refund_002](http://127.0.0.1:8000/v1/actions/req_refund_002)" `
  -Headers @{ "X-API-Key" = "dev-secret-key" }
```

---

## Docker Deployment

### Environment Variables

| Variable | Description | Default |
| :--- | :--- | :--- |
| `BOUNCER_API_KEY` | API key required in `X-API-Key` for `/v1/*` routes | Unset (auth disabled if empty) |
| `BOUNCER_POLICY_PATH` | Path to YAML policy file | `rules/policies.yaml` |
| `BOUNCER_DB_PATH` | Path to SQLite audit database file | `data/bouncer.db` |
| `BOUNCER_TARGET_ROUTES` | JSON map of `target_system` (or `target_system:action`) to URL | `{}` |
| `BOUNCER_APPROVAL_WEBHOOK_URL` | Webhook URL notified when a request enters `HOLD` | Unset |

### Build and Start with Docker Compose

From PowerShell:

```powershell
cd C:\Users\abhis\safety-bouncer
docker compose up --build -d
```

If running through WSL on Windows when Docker Desktop WSL integration is active:

```powershell
wsl bash -lc "cd /mnt/c/Users/abhis/safety-bouncer && docker compose up --build -d"
```

### Logs and Teardown

```powershell
# View container logs
docker compose logs -f

# Stop and remove container while preserving the bouncer_data volume
docker compose down
```