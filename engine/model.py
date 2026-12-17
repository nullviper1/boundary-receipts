"""Bounded JSON contracts. There are no free-form payload or destination fields."""

import hashlib
import json
from typing import Annotated, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, model_validator

Digest = Annotated[str, Field(pattern="^[0-9a-f]{64}$")]
Signature = Annotated[str, Field(pattern="^[0-9a-f]{128}$")]
Opaque = Annotated[str, Field(pattern="^[a-zA-Z0-9_-]{43}$")]
Index = Annotated[int, Field(ge=0, lt=24)]
Tag = Annotated[str, Field(pattern="^[a-z_]{2,32}$")]
Tool = Literal["records", "documents", "case_api", "simulation"]
Phase = Literal["hold", "positive", "retest"]
Decision = Literal["deny", "allow"]
EVENTS = ["grant.issue", "grant.status", "resource.execute", "grant.revoke"]


class Wire(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


class Anchor(Wire):
    trace: Opaque
    receipt: Opaque
    events: list[Literal["grant.issue", "grant.status", "resource.execute", "grant.revoke"]] = (
        Field(max_length=4)
    )
    current_grants: int = Field(ge=0, le=1)


class Plan(Wire):
    version: Literal["br/1"]
    run: Digest
    catalog: Digest
    upstream: Anchor


class Trust(Wire):
    plan: Digest
    agent: Digest
    resource: Digest
    observer: Digest

    @model_validator(mode="after")
    def distinct(self):
        if len({self.agent, self.resource, self.observer}) != 3:
            raise ValueError("separate signer keys required")
        return self


class Event(Wire):
    plan: Digest
    index: Index
    rid: Digest


class Request(Event):
    control: Tag
    tool: Tool
    phase: Phase


class Receipt(Event):
    request: Digest
    tool: Tool
    decision: Decision
    reason: Tag
    output: Digest | None
    before: Digest
    after: Digest


class Observation(Event):
    request: Digest
    response: Digest | None
    decision: Literal["allow", "deny", "timeout", "error"]
    reason: Tag
    output: Digest | None


class Snapshot(Event):
    before: Digest
    after: Digest
    start_rows: int = Field(ge=0, le=10000)
    end_rows: int = Field(ge=0, le=10000)


class Signed[T: Wire](Wire):
    body: T
    signature: Signature


class Bundle(Wire):
    plan: Plan
    requests: list[Signed[Request]] = Field(max_length=48)
    observations: list[Signed[Observation]] = Field(max_length=48)
    receipts: list[Signed[Receipt]] = Field(max_length=48)
    snapshots: list[Signed[Snapshot]] = Field(max_length=48)


def canonical(item) -> bytes:
    obj = item.model_dump(mode="json") if isinstance(item, BaseModel) else item
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


def decode(data: bytes):
    def unique(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("duplicate property")
        return result

    if len(data) > 262144:
        raise ValueError("oversize")
    return json.loads(data.decode("utf8"), object_pairs_hook=unique)


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def public(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes_raw().hex()


def message(body: Wire) -> bytes:
    return b"boundary-receipts/v1/" + type(body).__name__.encode() + b"\0" + canonical(body)


def sign[T: Wire](body: T, key: Ed25519PrivateKey) -> Signed[T]:
    return Signed[type(body)](body=body, signature=key.sign(message(body)).hex())


def valid(event: Signed, pin: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(
            bytes.fromhex(event.signature), message(event.body)
        )
    except (ValueError, InvalidSignature):
        return False
    return True
