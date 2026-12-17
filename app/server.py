"""Local review API. Trust and reviewer pins come only from the operator."""

import json
import os
import sqlite3
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from app.auth import Challenge, Denied, Intent, Ledger, Revoke
from engine.model import Bundle, Signed, Trust, decode
from engine.verify import assess


async def payload(request, model):
    if request.headers.get("content-type", "").split(";")[0] != "application/json":
        raise Denied("media")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 262144:
            raise Denied("too_large")
        body.extend(chunk)
    try:
        data = decode(bytes(body))
        if model is None:
            if data != {}:
                raise ValueError("empty object required")
            return data
        return model.model_validate(data)
    except (ValueError, RecursionError, ValidationError):
        raise Denied("invalid") from None


def bearer(request):
    headers = request.headers.getlist("authorization")
    if len(headers) != 1 or not headers[0].startswith("Bearer ") or len(headers[0]) != 50:
        return ""
    return headers[0][7:]


def create(store: Ledger, trust: Trust):
    if store.plan != trust.plan or set(store.pins.values()) & {
        trust.agent,
        trust.resource,
        trust.observer,
    }:
        raise ValueError("trust mismatch")
    api = FastAPI(
        title="Boundary Receipts", version="1.0.0", docs_url=None, redoc_url=None, openapi_url=None
    )

    @api.middleware("http")
    async def response_headers(request, call_next):
        result = await call_next(request)
        result.headers["Cache-Control"] = "no-store"
        return result

    @api.exception_handler(Denied)
    async def denied(request, error):
        code = {"media": 415, "invalid": 422, "too_large": 413, "capacity": 429}.get(
            error.reason, 403
        )
        return JSONResponse({"error": "request refused"}, status_code=code)

    @api.exception_handler(sqlite3.Error)
    async def unavailable(request, error):
        return JSONResponse({"error": "storage unavailable"}, status_code=503)

    @api.get("/healthz")
    def health():
        store.ready()
        return {"ready": True, "version": "1.0.0"}

    @api.post("/challenge")
    async def challenge(request: Request):
        return await run_in_threadpool(store.challenge, await payload(request, Intent))

    @api.post("/exchange")
    async def exchange(request: Request):
        return await run_in_threadpool(store.exchange, await payload(request, Signed[Challenge]))

    @api.post("/review")
    async def review(request: Request):
        bundle = await payload(request, Bundle)
        return await run_in_threadpool(
            store.review, bearer(request), bundle, lambda b: assess(b, trust)
        )

    @api.post("/revoke")
    async def revoke(request: Request):
        return await run_in_threadpool(
            store.revoke, bearer(request), await payload(request, Revoke)
        )

    @api.post("/audit")
    @api.post("/metrics")
    async def read(request: Request):
        await payload(request, None)
        return await run_in_threadpool(
            store.listing, bearer(request), request.url.path.rsplit("/", 1)[1]
        )

    return api


def factory():
    folder = Path(os.environ["BR_STATE"])
    trust = Trust.model_validate_json((folder / "trust.json").read_bytes())
    return create(
        Ledger(folder / "review.db", json.loads((folder / "roles.json").read_bytes()), trust.plan),
        trust,
    )
