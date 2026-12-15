"""Agent-facing API: nonces, sessions, capability tokens and budget decisions."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError

from app.schemas import (
    CapabilityRequest,
    CapabilityResponse,
    CreateSessionRequest,
    InvokeRequest,
    InvokeResponse,
    NonceRequest,
    NonceResponse,
    SessionResponse,
)
from app.security import (
    SignatureCheck,
    bearer_token,
    fingerprint,
    resolve_capability,
    verify_signed_request,
)
from app.state import AppState, get_state
from app.store import Agent
from engine.models import Context
from engine.policy import POOLS
from engine.report import sarif

router = APIRouter(prefix="/v1", tags=["agent"])

StateDep = Annotated[AppState, Depends(get_state)]


def _parse[ModelT: BaseModel](model: type[ModelT], body: bytes) -> ModelT:
    try:
        return model.model_validate_json(body or b"{}")
    except ValidationError as exc:
        raise RequestValidationError(exc.errors(include_url=False)) from exc


def _require_agent(state: AppState, check: SignatureCheck, action: str) -> Agent:
    if check.authenticated and check.agent is not None:
        return check.agent
    state.store.audit(
        actor=check.agent_id or "anonymous",
        action=action,
        outcome="denied",
        detail={"reason": check.failure or "unauthenticated"},
        now=state.clock(),
    )
    # Deliberately generic: the audit log carries the precise reason.
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "request authentication failed")


@router.post("/nonces", response_model=NonceResponse)
def issue_nonce(payload: NonceRequest, state: StateDep) -> NonceResponse:
    """Issue a single-use, short-lived freshness nonce for the next signed request."""
    agent = state.store.get_agent(payload.agent_id)
    if agent is None or agent.status != "active":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "agent not eligible")
    issued = state.store.issue_nonce(
        payload.agent_id,
        state.clock(),
        state.settings.nonce_ttl_seconds,
        state.settings.max_outstanding_nonces,
    )
    if issued is None:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many outstanding nonces")
    nonce, expires_at = issued
    return NonceResponse(nonce=nonce, expires_at=expires_at)


@router.post("/sessions", response_model=SessionResponse, status_code=status.HTTP_201_CREATED)
async def create_session(request: Request, state: StateDep) -> SessionResponse:
    body = await request.body()
    _parse(CreateSessionRequest, body)
    check = verify_signed_request(request, body, state, bearer=None)
    agent = _require_agent(state, check, "session.create")
    session_id = state.store.create_session(agent.agent_id, state.clock())
    state.store.audit(
        actor=agent.agent_id,
        action="session.create",
        outcome="ok",
        detail={"session": fingerprint(session_id)},
        now=state.clock(),
    )
    return SessionResponse(session_id=session_id, agent_id=agent.agent_id)


@router.post(
    "/capabilities", response_model=CapabilityResponse, status_code=status.HTTP_201_CREATED
)
async def issue_capability(request: Request, state: StateDep) -> CapabilityResponse:
    """Mint a 30-second capability token limited to a subset of the agent's scopes."""
    body = await request.body()
    payload = _parse(CapabilityRequest, body)
    check = verify_signed_request(request, body, state, bearer=None)
    agent = _require_agent(state, check, "capability.issue")
    now = state.clock()

    session = state.store.get_session(payload.session_id)
    if session is None or session.agent_id != agent.agent_id or session.revoked_at is not None:
        state.store.audit(
            actor=agent.agent_id,
            action="capability.issue",
            outcome="denied",
            detail={
                "reason": "session invalid or revoked",
                "session": fingerprint(payload.session_id),
            },
            now=now,
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, "session invalid or revoked")

    escalated = sorted(set(payload.scopes) - set(agent.allowed_scopes))
    if escalated:
        state.store.audit(
            actor=agent.agent_id,
            action="capability.issue",
            outcome="denied",
            detail={"reason": "scope escalation", "scopes": escalated},
            now=now,
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"scopes not permitted: {escalated}")

    ttl = state.settings.token_ttl_seconds
    token, expires_at = state.store.issue_token(
        session.session_id, agent.agent_id, payload.scopes, now, ttl
    )
    state.store.audit(
        actor=agent.agent_id,
        action="capability.issue",
        outcome="ok",
        detail={"token": fingerprint(token), "scopes": sorted(set(payload.scopes)), "ttl": ttl},
        now=now,
    )
    return CapabilityResponse(
        token=token, scopes=sorted(set(payload.scopes)), expires_at=expires_at, ttl_seconds=ttl
    )


@router.post("/reservations", response_model=InvokeResponse)
async def reserve(request: Request, state: StateDep) -> JSONResponse:
    body = await request.body()
    payload = _parse(InvokeRequest, body)
    bearer = bearer_token(request)
    check = verify_signed_request(request, body, state, bearer)
    agent = _require_agent(state, check, "budget.reserve")
    release = payload.release
    pool = POOLS[release.dataset]
    with state.store.decision_transaction() as cur:
        grant = resolve_capability(state, bearer, agent.agent_id, payload.session_id)
        now = state.clock()
        if grant.status != "valid" or "reserve:" + release.dataset not in (grant.scopes or []):
            state.store.audit(
                actor=agent.agent_id,
                action="budget.reserve",
                outcome="forbidden",
                detail={"reason": "inactive or insufficient grant"},
                now=now,
            )
            return JSONResponse({"detail": "inactive or insufficient grant"}, status_code=403)
        spent = cur.execute(
            "SELECT COALESCE(SUM(cost_micro),0) FROM reservations WHERE pool=?", (pool,)
        ).fetchone()[0]
        seen = (
            cur.execute(
                "SELECT 1 FROM reservations WHERE release_id=?", (release.release_id,)
            ).fetchone()
            is not None
        )
        decision = state.engine.evaluate(release, Context(spent=spent, seen=seen))
        if decision.verdict == "allow":
            cur.execute(
                "INSERT INTO reservations(release_id,pool,cost_micro,query_digest,actor,ts) VALUES (?,?,?,?,?,?)",
                (
                    release.release_id,
                    pool,
                    decision.cost_micro,
                    release.query_digest,
                    agent.agent_id,
                    now,
                ),
            )
        seq = state.store.audit(
            actor=agent.agent_id,
            action="budget.reserve",
            outcome=decision.verdict,
            detail={
                "release": release.release_id,
                "pool": pool,
                "cost": decision.cost_micro,
                "risk": decision.risk_score,
                "rules": [h.rule_id for h in decision.rule_hits],
            },
            now=now,
        )
        result = InvokeResponse(
            audit_seq=seq,
            decision=decision,
            sarif=sarif("epsilon-turnstile", [(str(seq), decision)]),
        )
        return JSONResponse(
            result.model_dump(mode="json"), status_code=200 if decision.verdict == "allow" else 403
        )
