"""Internal HTTP service. Its only client is the QuantumGuard API, which authenticates users, enforces RBAC and
passes the acting user's name; the agent re-checks the four-eyes rule itself, so a bug in one place is not enough.

Auth: `Authorization: Bearer <QG_AGENT_TOKEN>` (compared in constant time). Sources must resolve inside one of
QG_AGENT_ALLOWED_ROOTS. One investigation runs at a time.
"""
from __future__ import annotations

import hmac
import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from .audit import verify
from .investigate import Agent, ApprovalError, Status, Store

_ACTOR = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")


class InvestigationRequest(BaseModel):
    source: str = Field(max_length=1024)
    requested_by: str

    @field_validator("requested_by")
    @classmethod
    def _actor(cls, v: str) -> str:
        if not _ACTOR.match(v):
            raise ValueError("invalid actor name")
        return v


class DecisionRequest(BaseModel):
    approve: bool
    actor: str
    comment: str = Field(default="", max_length=1000)

    @field_validator("actor")
    @classmethod
    def _actor(cls, v: str) -> str:
        if not _ACTOR.match(v):
            raise ValueError("invalid actor name")
        return v


def create_app(store: Store, agent: Agent, token: str, allowed_roots: list[Path], workers: int = 1) -> FastAPI:
    if len(token) < 24:
        raise ValueError("QG_AGENT_TOKEN must be at least 24 characters")
    roots = [r.resolve() for r in allowed_roots]
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="qg-investigation")
    recovered = agent.recover()
    app = FastAPI(title="QuantumGuard agent", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.recovered = recovered

    def auth(authorization: Annotated[str | None, Header()] = None) -> None:
        presented = (authorization or "").removeprefix("Bearer ")
        if not authorization or not hmac.compare_digest(presented.encode(), token.encode()):
            raise HTTPException(401, "unauthorized")

    def load(inv_id: str):
        try:
            return store.load(inv_id)
        except (ValueError, FileNotFoundError):
            raise HTTPException(404, "no such investigation") from None

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/investigations", status_code=202, dependencies=[Depends(auth)])
    def start(req: InvestigationRequest) -> dict:
        src = Path(req.source).resolve()
        if not src.is_dir() or not any(src == r or r in src.parents for r in roots):
            raise HTTPException(400, "source must be a directory inside an allowed root")
        inv = agent.create(src, req.requested_by)
        pool.submit(agent.run, inv.id)
        return {"id": inv.id, "status": inv.status.value}

    @app.get("/investigations", dependencies=[Depends(auth)])
    def list_all() -> list[dict]:
        return [{"id": i.id, "status": i.status.value, "source": i.source, "requested_by": i.requested_by,
                 "created": i.created} for i in store.list()]

    @app.get("/investigations/{inv_id}", dependencies=[Depends(auth)])
    def get(inv_id: str) -> dict:
        return load(inv_id).to_dict()

    @app.get("/investigations/{inv_id}/report", response_class=PlainTextResponse, dependencies=[Depends(auth)])
    def report(inv_id: str) -> str:
        inv = load(inv_id)
        p = store.dir(inv.id) / "report.md"
        if not p.exists():
            raise HTTPException(409, f"no report yet ({inv.status.value})")
        return PlainTextResponse(p.read_text(), media_type="text/markdown; charset=utf-8")

    @app.get("/investigations/{inv_id}/audit", dependencies=[Depends(auth)])
    def audit(inv_id: str) -> dict:
        inv = load(inv_id)
        ok, n, problem = verify(store.dir(inv.id))
        return {"intact": ok, "events_checked": n, "problem": problem, "events": store.audit(inv.id).events()}

    @app.post("/investigations/{inv_id}/decision", dependencies=[Depends(auth)])
    def decide(inv_id: str, req: DecisionRequest) -> dict:
        load(inv_id)
        try:
            return agent.decide(inv_id, req.actor, req.approve, req.comment).to_dict()
        except ApprovalError as e:
            raise HTTPException(409, str(e)) from None

    @app.get("/investigations/{inv_id}/patch", response_class=PlainTextResponse, dependencies=[Depends(auth)])
    def patch(inv_id: str) -> PlainTextResponse:
        inv = load(inv_id)
        if inv.status != Status.APPROVED:
            raise HTTPException(409, "the patch is released only after approval")
        return PlainTextResponse((store.outbox / f"{inv.id}.patch").read_text(), media_type="text/x-diff; charset=utf-8")

    return app


def app_from_env() -> FastAPI:
    data = Path(os.environ.get("QG_AGENT_DATA", "agent-data"))
    if not data.is_absolute() or not data.is_dir() or not os.access(data, os.W_OK):
        raise SystemExit(f"QG_AGENT_DATA must be an existing, writable, absolute directory (got {data}); in Docker it "
                         "must be the same absolute path on the host, because sandbox containers bind-mount it")
    store = Store(data)
    roots = [Path(p) for p in os.environ.get("QG_AGENT_ALLOWED_ROOTS", "").split(os.pathsep) if p]
    if not roots:
        raise SystemExit("set QG_AGENT_ALLOWED_ROOTS")
    token = os.environ.get("QG_AGENT_TOKEN", "")
    return create_app(store, Agent(store), token, roots)
