"""Self-contained review page. Only escaped, bounded data, no scripts or external URLs."""

import json
from html import escape
from pathlib import Path

from engine.policy import CONTROLS
from engine.verify import PASS

BASE = Path(__file__).resolve().parents[1]
LABELS = {
    "verified_deny": "Denied",
    "verified_allow": "Allowed",
    "inconclusive": "Incomplete",
    "operational_error": "Error",
    "conflict": "Conflict",
    "control_failed": "Unproven",
}


def html(report):
    labels = json.loads((BASE / "fixtures/baseline.json").read_bytes())
    panels = []
    complete = 0
    for i, (c, base) in enumerate(zip(CONTROLS, labels, strict=True)):
        group = report.checks[3 * i : 3 * i + 3]
        if base["control"] != c.name or base["evidence"] != "inconclusive":
            raise ValueError("invalid baseline")
        complete += int(all(x.outcome in PASS for x in group))
        cells = "".join(
            f'<span class="cell {"" if row.outcome in PASS else "warn"}">{LABELS[row.outcome]}</span>'
            for row in group
        )
        traces = []
        for row in group:
            gaps = " · ".join(f"{k} {v}" for k, v in row.gaps.items()) or "All evidence present"
            traces.append(
                f"<li><code>{row.rid[:12]}</code> {escape(gaps)} <small>Risk {row.risk}/100</small></li>"
            )
        panels.append(f"""<details>
        <summary class="grid"><b><em>{i + 1:02}</em>{escape(c.title)}</b>{cells}<span class="toggle" aria-hidden="true"></span></summary>
        <section><p>Hold reason <code>{c.pending}</code> &nbsp; / &nbsp; Positive task <strong>{escape(c.action)}</strong></p>
        <p>Illustrative baseline &nbsp; · &nbsp; {escape(base["note"])}</p>
        <ul>{"".join(traces)}</ul><p>{escape(c.fix)}</p></section></details>""")
    template = (BASE / "engine/review.html").read_text(encoding="utf8")
    counts = report.counts
    denied, allowed = counts.get("verified_deny", 0), counts.get("verified_allow", 0)
    return (
        template.replace("@status", "PASS" if report.accepted else "HOLD")
        .replace("@short", report.run[:12])
        .replace("@id", report.bundle_hash)
        .replace("@denied", str(denied))
        .replace("@allowed", str(allowed))
        .replace("@gaps", str(24 - denied - allowed))
        .replace("@complete", str(complete))
        .replace("@rows", "".join(panels))
    )
