"""Use a new isolated test observer to sign a contradictory but well-formed measurement."""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engine.model import public, sign
from engine.verify import assess
from scripts.evaluate import sample


@pytest.mark.parametrize("index", range(0, 24, 3))
def test_valid_signature_is_insufficient(index):
    b, t = sample()
    observer = Ed25519PrivateKey.generate()
    pins = t.model_copy(update={"observer": public(observer)})
    measured = b.snapshots[index].body
    next_row = b.snapshots[index + 1].body
    b.snapshots[index] = sign(
        measured.model_copy(update={"after": next_row.after, "end_rows": next_row.end_rows}),
        observer,
    )
    b.snapshots[:] = [sign(r.body, observer) for r in b.snapshots]
    report = assess(b, pins)
    assert not report.accepted
    assert report.checks[index].outcome == "conflict"
    assert report.checks[index].risk == 25
    assert report.checks[index].gaps == {"R4": "state differs from expected effect"}
    assert report.counts["verified_deny"] == 15
