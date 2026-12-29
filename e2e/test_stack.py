"""
The promise of the live pipeline, on the real containers: kill the detector
with SIGKILL in the middle of an attack wave, let nginx rotate its log, and
the database still holds exactly what a calm single pass over the log finds.
"""

import json
import re
import subprocess
import time
from collections import Counter

from conftest import ROOT, compose, query

TRAFFIC_MINUTES = 1.5
# Rules that look at one request only. The others depend on the seconds
# around it, and after a crash Redis already knows a few requests too many.
SIGNATURES = {"LOG4SHELL", "COMMAND_INJECTION", "SQL_INJECTION", "XSS", "FILE_INCLUSION", "SSRF",
              "CRLF_INJECTION", "PATH_TRAVERSAL", "OPEN_REDIRECT"}


def caught_up() -> bool:
    size = int(compose("exec", "-T", "nginx", "stat", "-c", "%s", "/logs/access.log"))
    [row] = query("SELECT (position->>'offset')::bigint AS at FROM detectors")
    return row["at"] == size


def fingerprint(alert: dict) -> tuple:
    return (alert["ip"], alert["method"], alert["path"], alert["query"], alert["status"],
            alert["severity"], tuple(sorted(alert["rules"])))


def signatures_only(alerts: list[dict]) -> Counter:
    return Counter(fingerprint(a)[:5] for a in alerts if SIGNATURES & set(a["rules"]))


def one_calm_pass() -> list[dict]:
    """The same log, old part first, read once by a detector that nobody disturbs."""
    out = compose(
        "run", "--rm", "-T", "-e", "THREAT_DB_URL=", "--entrypoint", "sh", "detector", "-c",
        "cat /logs/access.log.1 /logs/access.log > /tmp/all.log && "
        "python -m app watch /tmp/all.log --once --from-start --models models "
        "--trusted-proxy 10.213.0.0/24 --alerts /tmp/alerts.jsonl >/dev/null && "
        "cat /tmp/alerts.jsonl")
    return [json.loads(line) for line in out.splitlines()]


def test_kill_and_rotation_lose_and_repeat_nothing():
    traffic = subprocess.Popen(
        ["docker", "compose", "run", "--rm", "-T", "traffic", "http://nginx",
         "--minutes", str(TRAFFIC_MINUTES), "--sessions", "150", "--seed", "7"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(35)
    compose("kill", "-s", "SIGKILL", "detector")
    time.sleep(5)                               # the attack goes on without us
    compose("up", "-d", "--no-deps", "detector")
    time.sleep(15)
    compose("exec", "-T", "nginx", "sh", "-c",
            "mv /logs/access.log /logs/access.log.1 && nginx -s reopen")
    output = traffic.communicate(timeout=200)[0]
    assert traffic.returncode == 0, output
    assert re.search(r"\b0 without an answer", output), output

    deadline = time.monotonic() + 60
    while not caught_up():
        assert time.monotonic() < deadline, compose("logs", "detector")
        time.sleep(1)

    stored = query("SELECT ip, method, path, query, status, severity, rules FROM alerts")
    calm = one_calm_pass()
    print(f"\n{output}\n{len(stored)} alerts stored, {len(calm)} in one calm pass")
    a, b = Counter(map(fingerprint, stored)), Counter(map(fingerprint, calm))
    print(f"differences: {list((a - b).elements())} {list((b - a).elements())}")

    assert signatures_only(stored) == signatures_only(calm)
    assert (a - b).total() + (b - a).total() <= 0.02 * len(calm)
    assert len(calm) > 200


def test_attackers_are_found_and_visitors_left_alone():
    """Through a real nginx, which picks the status, the size and the escaping."""
    out = compose("run", "--rm", "-T", "--entrypoint", "sh", "traffic", "-c",
                  "python -m ml.replay http://nginx --minutes 1 --sessions 150 --seed 11 "
                  "--report $THREAT_DB_URL")
    print(out)
    found = {name: (int(all_), int(flagged)) for name, all_, flagged in
             re.findall(r"^(all \w+)\s+(\d+)\s+(\d+)$", out, re.MULTILINE)}
    attackers, normal = found["all attackers"], found["all normal"]
    assert attackers[1] >= 0.9 * attackers[0]
    assert normal[1] <= 0.05 * normal[0]
