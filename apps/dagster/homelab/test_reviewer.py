"""python -m pytest apps/dagster/homelab (needs dagster)"""

from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("dagster")
import patterns
import review
import reviewer
from test_review import gap

T = datetime(2026, 12, 20, tzinfo=timezone.utc)


def known(n, **kw):
    return gap(**{"id": n, "issue": None, "status": "open", "closed_at": None, "posted": None, "title": str(n), **kw})


def test_at_most_a_few_new_issues_the_worst_first():
    gaps = [known(1, serious="low"), known(2), known(3, proven=False), known(4, serious="medium"), known(5, addresses=8), known(6, status="not planned")]
    assert [(w, g["id"]) for w, g in reviewer.plan(gaps, [T], 3)] == [("open", 5), ("open", 2), ("open", 3), ("wait", 4), ("wait", 1)]
    assert {w for w, _ in reviewer.plan(gaps, [T], 0)} == {"wait"}


def test_closed_ones():
    fixed = known(1, issue=7, status="fixed", closed_at=T, last=T + timedelta(hours=5))
    fixed["posted"] = patterns.digest(review.section(fixed))
    # Seen on the old build: not back. Seen after the next update: back.
    assert reviewer.plan([fixed], [T - timedelta(days=1)], 3) == []
    assert reviewer.plan([fixed], [T + timedelta(hours=6)], 3) == []
    assert [w for w, _ in reviewer.plan([fixed], [T + timedelta(hours=1)], 3)] == ["reopen"]
    # Not planned: only the count goes up.
    assert [w for w, _ in reviewer.plan([{**fixed, "status": "not planned", "visits": 3}], [T + timedelta(hours=1)], 3)] == ["update"]
