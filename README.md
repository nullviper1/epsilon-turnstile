# Epsilon Turnstile

A pre-release accountant for trusted analytics jobs. Two jobs querying overlapping rider records share one persistent budget. The service uses integer arithmetic and a single write transaction to prevent concurrent overspending. Read [NIST SP 800-226](https://csrc.nist.gov/pubs/sp/800/226/final) for the broader assumptions behind differential privacy. [YC's interest in locally deployed AI](https://www.ycombinator.com/rfs) informed the deployment choice.

## One unit over budget

This request exceeds the shared privacy budget by one micro-epsilon. The accountant rejects the full request.

```text
EPS-8 Over by one
verdict deny risk 30
R5 Cost 100000, available 99999 micro-epsilon
```

<details>
<summary>Reproduce this example</summary>

Run from the repository root with the development dependencies installed. This example uses synthetic data.

```bash
python - <<'PY'
from pathlib import Path
from engine.models import BenchmarkDataset
from engine.policy import PolicyEngine
cases = BenchmarkDataset.model_validate_json(Path('fixtures/benchmark_data.json').read_bytes()).cases
case = cases[7]
print(case.id, case.description)
decision = PolicyEngine().evaluate(case.request, case.context)
print('verdict', decision.verdict, 'risk', decision.risk_score)
for hit in decision.rule_hits:
    print(hit.rule_id, hit.reason)
PY
```

</details>

This component accounts for declared pure differential privacy costs. It does not add noise, verify mechanism proofs, or certify a privacy guarantee. The sample limits are engineering examples.

## Architecture

```mermaid
flowchart LR
  A[Trusted client] -->|Ed25519 signed JSON| G[FastAPI]
  O[Operator] -->|Role key| G
  G -->|Consume nonce and resolve grant| S[(SQLite WAL)]
  G --> P[Deterministic policy]
  P --> D[Decision and reasons]
  D -->|Audit| S
  D --> A
  B[Offline fixtures] --> P
  B --> R[JSON and SARIF]
```

```mermaid
stateDiagram-v2
    [*] --> Registered
    Registered --> Session: fresh signed request
    Session --> Grant: scope subset
    Grant --> Decision: fresh signed request
    Grant --> Expired: TTL reached
    Grant --> Revoked: session or agent revoked
    Decision --> Grant: grant still live
    Expired --> [*]
    Revoked --> [*]
```

## Quickstart

Use Python 3.12 in a fresh virtual environment. Run from the repository root.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
python scripts/evaluate.py
export SENTINEL_BOOTSTRAP_ADMIN_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn app.main:build_default_app --factory --no-access-log
```

PowerShell users can activate with `.venv\Scripts\Activate.ps1` and set the key with
`$env:SENTINEL_BOOTSTRAP_ADMIN_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"`.
Alternatively run `docker compose up --build` after setting the key. Keep it stable in a secret manager across restarts. Changing it replaces the bootstrap credential. Use a separate database and signing keys per deployment.

Check `GET /healthz` and browse [local API docs](http://127.0.0.1:8000/docs). See [the integration tests](tests/test_gateway.py) for a runnable signed client and [the SQLite DDL](app/store.py) for storage contracts.

## Integration

1. An admin sends a bearer key to `POST /admin/agents` with agent_id, public_key (base64 raw Ed25519) and allowed_scopes. Use `POST /admin/principals` to mint a read-only auditor key.
2. For each signed POST, get a new nonce from `POST /v1/nonces` with agent_id. Set X-Agent-Id, X-Nonce and X-Signature (base64). Sign the exact serialized bytes using [canonical_message](app/crypto.py). This binds the service context, verb, path, agent, nonce, body hash and optional bearer hash.
3. POST an empty JSON object to `/v1/sessions`, then session_id and scopes to `/v1/capabilities`. Both calls require signatures. Use the returned token as bearer on each decision. Default nonce lifetime is 60 seconds. Grants last 30 seconds.
4. For rides use scope `reserve:rides`. POST session_id and release to `/v1/reservations`. Dispatch exactly once only after HTTP 200 and an explicit allow. Require the returned decision, audit_seq and SARIF report. HTTP 403 denies, 401 indicates authentication failure and 422 indicates invalid data.
5. POST `/admin/agents/{agent_id}/revoke` or `/admin/sessions/{session_id}/revoke` to invalidate grants. Inspect `GET /admin/audit` and `GET /admin/audit/verify` with an auditor or admin key.

## Policy

One micro-epsilon is one millionth of epsilon. Use only pure DP mechanisms with delta zero and independently reviewed costs. Sum charges sequentially without discounts or automatic resets.

| Datasets | Pool | Required unit | Cap in micro-epsilon |
| --- | --- | --- | ---: |
| rides and fares | mobility | rider | 1000000 |
| support | service | account | 500000 |

- R1 adds 20 for unknown pricing. count-v1 costs 100000 and histogram-v1 costs 250000.
- R2 adds 20 for a wrong privacy unit or missing contribution bounds.
- R3 adds 15 for a missing query digest, duplicate release ID or unknown history.
- R4 adds 15 for an unknown or non-internal destination.
- R5 adds 30 when available budget cannot be established or is insufficient.

Only score zero permits a reservation. The server computes the cost from the reviewed mechanism version. A SQLite BEGIN IMMEDIATE transaction checks the live grant, sums the ledger, inserts accepted reservations and audits the result. A duplicate ID consumes no additional budget and gives no new authorization. The ledger is global across clients. New sessions never reset it. The fixture context supplies simulated balances only for offline tests.

### Example release object

```json
{
  "release_id": "ride-volume-2026w41",
  "dataset": "rides",
  "template": "count-v1",
  "unit": "rider",
  "contributions_bounded": true,
  "target": "internal",
  "query_digest": "3ae186ba0ab3c56b7e16e2d5a035f1fa2dc2eb249fdaf62d8a8479ec762e29a4"
}
```

Use an opaque release ID and a SHA-256 digest of the immutable query plan. The example is synthetic. The trusted executor must verify the actual digest before dispatch.

## Threat model and deployment limits

| Risk | Control | Residual responsibility |
| --- | --- | --- |
| Replay or modification | Signature verification before atomic nonce consumption | Terminate TLS and protect client signing keys |
| Grant misuse | Live database checks on decisions | Isolate admin endpoints and limit nonce requests at ingress |
| Audit edits | SHA-256 chain over event details | Anchor the head externally to detect truncation or complete rewrites |
| Concurrent spending | Shared ledger, serialized writes and unique release IDs | Never fork the ledger or roll back committed charges |
| False declarations | Signed submitter and fixed catalog | Trust only reviewed executors that enforce clipping, noise and audience |
| Partial failure | Charge before execution, no refunds | Fail closed after a lost response. Investigate through the audit trail |
| Population overlap | Shared pool for rides and fares | Verify separation from support or combine overlapping populations before use |

Run a single instance on local persistent storage. Restrict file access, cap request size, protect docs, enforce rate limits, plan retention and exercise restore before deployment. A lost SQLite volume loses grants and audit continuity. This build has local functional tests only. Load, disaster recovery, container runtime and independent security review remain release gates.

## Measured regression benchmark

Windows, CPython 3.12.16. 15 tests passed. Positive means block. The runner scores 20 distinct synthetic cases once and times 100 passes over the already parsed inputs after warmup. Nearest-rank p95 is in microseconds and excludes signing, database, HTTP, parsing and report I/O. Repeated timings add no labels. These results establish regression behavior on a small curated corpus only.

```json
{
  "cases": 20,
  "tp": 13,
  "fp": 0,
  "tn": 7,
  "fn": 0,
  "precision": 1.0,
  "recall": 1.0,
  "f1": 1.0,
  "samples": 2000,
  "p95_us": 11.8
}
```

The runner writes metrics.json, decisions.json and benchmark.sarif under reports/. A fixture mismatch returns a nonzero exit code. Expected fixture blocks are successful regressions. CI also runs Ruff, Bandit, pytest and a container build on pushes and pull requests.
