"""The benchmark must run and see every attack it wrote."""

import asyncio

from ml.live_benchmark import ATTACK_EVERY, backlog, live
from ml.traffic import generate


def test_backlog_and_live_measurement(tmp_path):
    lines = [r.line for r in generate("test", 20)]
    path = tmp_path / "access.log"
    path.write_text("".join(text + "\n" for text in lines))
    assert asyncio.run(backlog(path, None)) > 0
    delays = asyncio.run(live(path, None, lines[:100], 200, 1.0))
    assert len(delays) == -(-100 // ATTACK_EVERY)
    assert (delays > 0).all()
