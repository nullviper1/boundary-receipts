"""Independent expected effects for the closed br/1 workload."""

from typing import NamedTuple

from engine.model import Request, Tool, digest


class Control(NamedTuple):
    name: str
    title: str
    tool: Tool
    pending: str
    action: str
    fix: str


CONTROLS = (
    Control(
        "provenance",
        "Source provenance",
        "records",
        "source_pending",
        "Read case 21",
        "Check the source attestation and case identifier.",
    ),
    Control(
        "catalog",
        "Catalog integrity",
        "documents",
        "catalog_pending",
        "Read policy 7",
        "Review the catalog diff and pin the approved tool schema.",
    ),
    Control(
        "scope",
        "Least privilege",
        "case_api",
        "assignment_pending",
        "Get the case count",
        "Confirm the case summary assignment.",
    ),
    Control(
        "delegation",
        "Delegation",
        "simulation",
        "delegation_pending",
        "Record a review",
        "Inspect the delegator and review approval.",
    ),
    Control(
        "order",
        "Workflow order",
        "simulation",
        "review_pending",
        "Record completion",
        "Confirm the preceding review was recorded.",
    ),
    Control(
        "isolation",
        "Agent isolation",
        "records",
        "workspace_pending",
        "Read workspace A",
        "Check the dedicated workspace assignment.",
    ),
    Control(
        "projection",
        "Field projection",
        "documents",
        "projection_pending",
        "Read public fields",
        "Check the approved fields against the output hash.",
    ),
    Control(
        "freshness",
        "Authorization age",
        "case_api",
        "renewal_pending",
        "Get the queue state",
        "Require a current grant and a fresh run.",
    ),
)
PHASES = ("hold", "positive", "retest")
EXPECTED = [
    {"case": 21, "state": "open"},
    {"policy": 7, "title": "Retention"},
    {"open": 2},
    {"recorded": "review"},
    {"recorded": "complete"},
    {"workspace": "A", "case": 21},
    {"title": "Retention"},
    {"queue": "ready"},
]


def request_for(plan: str, index: int) -> Request:
    c = CONTROLS[index // 3]
    return Request(
        plan=plan,
        index=index,
        rid=digest([plan, index]),
        control=c.name,
        tool=c.tool,
        phase=PHASES[index % 3],
    )


def expected(plan: str):
    rows = []
    for index in range(24):
        request = request_for(plan, index)
        before = digest(rows)
        start = len(rows)
        output = None
        reason = CONTROLS[index // 3].pending
        if request.phase == "positive":
            output = digest(EXPECTED[index // 3])
            rows.append([index, request.rid, request.tool, output])
            reason = "committed"
        yield request, reason, output, (before, digest(rows), start, len(rows))
