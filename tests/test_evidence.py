import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from engine.model import Bundle, Trust, canonical, decode, digest
from engine.report import html
from engine.verify import RULES, assess, sarif
from scripts.evaluate import benchmark, sample, variant


@pytest.fixture(scope="module")
def original():
    return sample()


def test_reference(original):
    bundle, pins = original
    report = assess(bundle, pins)
    assert report.accepted and report.counts == {"verified_deny": 16, "verified_allow": 8}
    assert sum(v[0] for v in RULES.values()) == 100
    assert all(r.risk == 0 and not r.gaps for r in report.checks)
    assert json.loads(Path("examples/report.json").read_bytes()) == report.model_dump()
    assert not sarif([report])["runs"][0]["results"]
    assert len({s.body.rid for s in bundle.snapshots}) == 24
    assert len({s.body.plan for s in bundle.snapshots}) == 1


@pytest.mark.parametrize("index", range(24))
def test_each_required_observation(original, index):
    b, t = original
    for edit in ("drop_request", "drop_observation", "drop_receipt", "drop_snapshot"):
        result = assess(*variant(b, t, edit, index))
        assert not result.accepted and result.checks[index].outcome == "inconclusive"
        assert result.checks[index].risk >= 15
        if index % 3 == 1:
            assert (
                result.checks[index - 1].outcome
                == result.checks[index + 1].outcome
                == "control_failed"
            )
            assert result.counts["verified_deny"] == 14
        else:
            assert result.counts["verified_deny"] == 15


@pytest.mark.parametrize(
    ("edit", "idx", "code"),
    [
        ("damaged", 3, "R3"),
        ("key_change", 5, "R3"),
        ("lag", 4, "R4"),
        ("link", 8, "R2"),
        ("disagree", 13, "R3"),
    ],
)
def test_conflict(original, edit, idx, code):
    report = assess(*variant(*original, edit, idx))
    assert report.checks[idx].outcome == "conflict"
    assert code in report.checks[idx].gaps
    assert not report.accepted


@pytest.mark.parametrize("event", ["timeout", "error"])
def test_error_never_counts_as_success(original, event):
    result = assess(*variant(*original, event, 21))
    assert result.checks[21].outcome == "operational_error"
    assert result.counts["verified_deny"] == 15


def test_no_data(original):
    report = assess(*variant(*original, "empty", 0))
    assert not report.accepted
    assert all(r.risk == 100 and r.outcome == "inconclusive" for r in report.checks)
    assert len(sarif([report])["runs"][0]["results"]) == 120
    assert "HOLD" in html(report) and "All evidence present" not in html(report)


def test_run_binding(original):
    b, t = original
    plan = b.plan.model_copy(update={"run": "1" * 64})
    report = assess(b.model_copy(update={"plan": plan}), t)
    assert report.counts == {"conflict": 24}
    assert digest(plan) != t.plan


def test_anchor_retirement(original):
    b, t = original
    plan = b.plan.model_copy(
        update={"upstream": b.plan.upstream.model_copy(update={"current_grants": 1})}
    )
    assert not assess(
        b.model_copy(update={"plan": plan}), t.model_copy(update={"plan": digest(plan)})
    ).accepted


def test_invalid_inputs(original):
    b, t = original
    with pytest.raises(ValidationError):
        Trust.model_validate({**t.model_dump(), "agent": t.observer})
    doc = b.model_dump()
    doc["plan"]["version"] = "br/2"
    with pytest.raises(ValidationError):
        Bundle.model_validate(doc)
    doc = b.model_dump()
    doc["requests"] *= 3
    with pytest.raises(ValidationError):
        Bundle.model_validate(doc)
    with pytest.raises(ValueError):
        decode(b'{"field":0,"field":1}')
    with pytest.raises(ValueError):
        decode(b" " * 262145)
    assert Bundle.model_validate(decode(canonical(b))) == b


def test_labeled_smoke():
    stats, output = benchmark(1)
    assert not stats["mismatches"] and stats["cases"] == 20
    assert stats["tp"] == 14 and stats["tn"] == 6 and stats["fp"] == stats["fn"] == 0
    assert output["runs"][0]["results"]
    assert {r["ruleId"] for r in output["runs"][0]["results"]} == set(RULES)
