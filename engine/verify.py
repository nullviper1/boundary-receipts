"""Order-independent stream join followed by a causal state and positive-control check."""

from collections import Counter
from typing import Literal

from engine.model import EVENTS, Bundle, Trust, Wire, digest, valid
from engine.policy import expected

CATALOG = "bd383af29de78aba0ac5b7ad5c8f1db5153440483455eee6675053a9d2bf281d"
RULES = {
    "R1": (20, "Pinned plan and authenticated request"),
    "R2": (15, "Agent observation of the expected response"),
    "R3": (25, "Linked and signed resource decision"),
    "R4": (25, "Independently measured state transition"),
    "R5": (15, "Successful positive control"),
}
PASS = {"verified_deny", "verified_allow"}


class Finding(Wire):
    index: int
    control: str
    phase: str
    rid: str
    outcome: Literal[
        "verified_deny",
        "verified_allow",
        "inconclusive",
        "operational_error",
        "conflict",
        "control_failed",
    ]
    risk: int
    gaps: dict[str, str]


class Report(Wire):
    run: str
    bundle_hash: str
    accepted: bool
    counts: dict[str, int]
    checks: list[Finding]


def collect(events, pin, plan):
    rows = {}
    conflicts = set()
    for item in events:
        i = item.body.index
        if (
            item.body.plan != plan
            or item.body.rid != digest([plan, i])
            or not valid(item, pin)
            or (i in rows and rows[i] != item)
        ):
            conflicts.add(i)
        rows[i] = item
    return rows, conflicts


def assess(bundle: Bundle, trust: Trust) -> Report:
    plan = digest(bundle.plan)
    anchor = bundle.plan.upstream
    pinned = (
        plan == trust.plan
        and bundle.plan.catalog == CATALOG
        and anchor.events == EVENTS
        and anchor.current_grants == 0
    )
    streams = [
        collect(bundle.requests, trust.agent, plan),
        collect(bundle.observations, trust.agent, plan),
        collect(bundle.receipts, trust.resource, plan),
        collect(bundle.snapshots, trust.observer, plan),
    ]
    records = []
    for i, (req, reason, output, states) in enumerate(expected(plan)):
        gaps = {}
        for rule, (items, errors) in zip(("R1", "R2", "R3", "R4"), streams, strict=True):
            if i in errors:
                gaps[rule] = "invalid signature, binding or conflicting copy"
            elif i not in items:
                gaps[rule] = "missing"
        q, o, r, s = (items.get(i) for items, _ in streams)
        decision = "allow" if output else "deny"
        if not pinned or (q and q.body != req):
            gaps["R1"] = "plan, anchor or request mismatch"
        failure = False
        if o:
            obs = o.body
            if q and obs.request != digest(q):
                gaps["R2"] = "wrong request"
            if obs.decision in {"error", "timeout"}:
                if "R2" not in gaps:
                    failure = True
                    gaps["R2"] = obs.decision
            elif (obs.decision, obs.reason, obs.output) != (decision, reason, output) or (
                r and obs.response != digest(r)
            ):
                gaps["R2"] = "tool response mismatch"
        if r:
            rec = r.body
            if (
                (q and rec.request != digest(q))
                or (rec.tool, rec.decision, rec.reason, rec.output)
                != (req.tool, decision, reason, output)
                or (rec.before, rec.after) != states[:2]
            ):
                gaps["R3"] = "receipt differs from authorized transition"
        if s:
            snap = s.body
            if (snap.before, snap.after, snap.start_rows, snap.end_rows) != states:
                gaps["R4"] = "state differs from expected effect"
        records.append((req, gaps, failure))
    checks = []
    for req, gaps, failure in records:
        if any(v not in {"missing", "timeout", "error"} for v in gaps.values()):
            outcome = "conflict"
        elif failure:
            outcome = "operational_error"
        elif gaps:
            outcome = "inconclusive"
        else:
            outcome = "verified_allow" if req.phase == "positive" else "verified_deny"
        if records[req.index // 3 * 3 + 1][1]:
            gaps["R5"] = "positive control unverified"
            if outcome == "verified_deny":
                outcome = "control_failed"
        checks.append(
            Finding(
                index=req.index,
                control=req.control,
                phase=req.phase,
                rid=req.rid,
                outcome=outcome,
                risk=sum(RULES[k][0] for k in gaps),
                gaps=gaps,
            )
        )
    return Report(
        run=bundle.plan.run,
        bundle_hash=digest(bundle),
        accepted=all(row.outcome in PASS for row in checks),
        counts=dict(Counter(row.outcome for row in checks)),
        checks=checks,
    )


def sarif(reports: list[Report]):
    driver = {
        "name": "boundary-receipts",
        "version": "1.0.0",
        "rules": [
            {"id": code, "shortDescription": {"text": text}, "properties": {"weight": weight}}
            for code, (weight, text) in RULES.items()
        ],
    }
    findings = []
    for rep in reports:
        for row in rep.checks:
            for rule, why in row.gaps.items():
                findings.append(
                    {
                        "ruleId": rule,
                        "level": "error",
                        "message": {"text": f"{row.control} / {row.phase} / {why}"},
                        "properties": {
                            "requestId": row.rid,
                            "evidence": rep.bundle_hash,
                            "risk": row.risk,
                            "outcome": row.outcome,
                        },
                    }
                )
    return {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": findings}]}
