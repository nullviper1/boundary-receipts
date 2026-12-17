"""Sign a scoped challenge only if it matches the intent and pinned plan."""

from app.auth import Challenge, Grant, Intent
from engine.model import digest, sign


def grant(client, actor, key, plan, action, body):
    intent = Intent(actor=actor, action=action, payload=digest(body))
    c = Challenge.model_validate(
        client.post("/challenge", json=intent.model_dump()).raise_for_status().json()
    )
    if c.plan != plan or c.model_dump(include=set(Intent.model_fields)) != intent.model_dump():
        raise ValueError("unexpected challenge")
    return Grant.model_validate(
        client.post("/exchange", json=sign(c, key).model_dump()).raise_for_status().json()
    )


def submit(client, actor, key, plan, action, body):
    g = grant(client, actor, key, plan, action, body)
    return (
        client.post("/" + action, headers={"Authorization": "Bearer " + g.token}, json=body)
        .raise_for_status()
        .json()
    )
