import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("SENTINELSOC_HOME", str(ROOT))


@pytest.fixture
def detector():
    from sentinelsoc.engine import Detector
    return Detector(ROOT / "rules")


@pytest.fixture
def lab_events():
    from sentinelsoc.lab import generate
    from sentinelsoc.parsers import parse_lines
    events, labels = [], {}
    for src, rows in generate().items():
        evs = parse_lines(src, [line for line, _ in rows], 2026)
        for ev, (_, lab) in zip(evs, rows):
            labels[ev["event.id"]] = lab
        events += evs
    return events, labels
