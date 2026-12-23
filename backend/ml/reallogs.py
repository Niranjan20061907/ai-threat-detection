"""
Run the full detector over a REAL, unlabelled access log:

    python -m ml.reallogs ../data/external/zanbil/access.log [--limit 1000000]

Real traffic has no labels, so this measures what labels aren't needed for:

  - alert volume: alerts per million requests and per day, for the rules,
    each model and the fused verdict
  - incidents: an analyst handles incidents, not requests. Alerts from one
    client IP no more than 30 minutes apart count as one
  - model-only alerts: flagged by the fused verdict with no rule firing.
    These are an UPPER BOUND on false alarms (some may be attacks the rules
    miss), grouped by path pattern so they can be looked at
  - recalibration (roadmap A4): the anomaly thresholds were set on simulated
    normal traffic. They are re-set at the 99.5th percentile of the FIRST
    half of this log (rule-flagged lines left out) and measured on the
    second half

Privacy: the log holds real visitors' IP addresses and URLs. Nothing
per-request is printed or saved: only counts and path patterns, with
digits masked and query strings dropped.

Every line goes through the production code path: parse_line, the per-IP
windows, the rules, the exported ONNX models and the fused verdict. With
--workers N the log is split by client IP over N processes: the windows are
per IP, so the result is the same as a single pass.
"""

import argparse
import asyncio
import json
import re
import sys
import zlib
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

from app.core.detection.inference import load_engine
from app.core.detection.rules import DEFAULT_BEHAVIOUR_RULES, DEFAULT_RULES, RuleEngine
from app.core.detection.site_profile import SiteProfile
from app.core.features.aggregator import WindowAggregator
from app.core.features.encoder import ENCODED_FEATURE_NAMES, encode
from app.core.features.event_store import InMemoryEventStore
from app.core.features.extractor import extract_request_features
from app.core.ingestion.parsers import parse_line
from ml.train import DEFAULT_OUT, NOVELTY_PERCENTILE

DEFAULT_RESULT = DEFAULT_OUT / "reallogs.json"
CHUNK = 20_000
FUSED_ALERT = 0.5
INCIDENT_GAP_SECONDS = 30 * 60
MODEL_COLUMNS = ("fused", "bot", "random_forest", "autoencoder", "isolation_forest")
RULE_NAMES = (*(r.name for r in (*DEFAULT_RULES, *DEFAULT_BEHAVIOUR_RULES)), "OVERSIZED_REQUEST")
RULE_BITS = {name: i for i, name in enumerate(RULE_NAMES)}
_DIGITS = re.compile(r"\d+")
_BOT = ENCODED_FEATURE_NAMES.index("is_known_bot")
ANOMALY_MODELS = ("autoencoder", "isolation_forest")


def path_pattern(path: str) -> str:
    """Path with numbers masked and the query dropped, capped at 64 characters."""
    pattern = _DIGITS.sub("#", path.split("?", 1)[0])
    return pattern if len(pattern) <= 64 else pattern[:63] + "…"


def recalibrated_threshold(scores: np.ndarray, rule_flagged: np.ndarray,
                           first_part: np.ndarray,
                           percentile: float = NOVELTY_PERCENTILE) -> float:
    """Percentile of the scores on the first part of the log, rule-flagged lines left out."""
    return float(np.percentile(scores[first_part & ~rule_flagged], percentile))


def count_incidents(clients: np.ndarray, times: np.ndarray, flagged: np.ndarray,
                    gap: float = INCIDENT_GAP_SECONDS) -> int:
    """Alerts from one client, each within `gap` seconds of the previous one, are one incident."""
    c, t = clients[flagged], times[flagged]
    if len(c) == 0:
        return 0
    order = np.lexsort((t, c))
    c, t = c[order], t[order]
    return 1 + int(((np.diff(c) != 0) | (np.diff(t) > gap)).sum())


async def _scan(path: Path, limit: int | None, models: Path | None, worker: int,
                workers: int, profile: SiteProfile | None = None) -> dict:
    """
    Score the lines of the clients that belong to this worker, in log order.
    models=None runs the rules only.
    """
    engine = load_engine(models)[0] if models is not None else None
    aggregator = WindowAggregator(InMemoryEventStore(),
                                  profile.asset_prefixes if profile else ())
    rules = RuleEngine(profile=profile)
    out: dict[str, list] = {k: [] for k in ("line", "rule", "fused", "bot", "status",
                                            "pattern", "random_forest", "autoencoder",
                                            "isolation_forest", "client", "time",
                                            "rules_mask", "is_asset", "pages_1m", "assets_1m")}
    client_ids: dict[str, int] = {}     # IP -> number, in memory only, never saved
    pattern_ids: dict[str, int] = {}
    fired: Counter[str] = Counter()
    lines = 0
    vectors, rule_chunk = [], []

    def flush() -> None:
        if not vectors:
            return
        X = np.asarray(vectors, dtype=np.float32)
        scores = engine.predict(X)
        for name in ("random_forest", "autoencoder", "isolation_forest"):
            out[name].extend(getattr(scores, name).tolist())
        out["fused"].extend(engine.verdict(X, np.asarray(rule_chunk)).score.tolist())
        out["bot"].extend((X[:, _BOT] > 0).tolist())
        vectors.clear()
        rule_chunk.clear()

    with path.open(encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f):
            if limit is not None and number >= limit:
                break
            if zlib.crc32(line.split(" ", 1)[0].encode()) % workers != worker:
                continue
            lines += 1
            entry = parse_line(line)
            if entry is None:
                continue
            behaviour = await aggregator.observe(entry, request_id=str(number))
            if engine is not None:
                vectors.append(encode(extract_request_features(entry), behaviour))
            result = rules.score(entry, behaviour=behaviour)
            fired.update({m.rule for m in result.matches})
            if engine is not None:
                rule_chunk.append(result.score)
            out["rules_mask"].append(sum(1 << RULE_BITS[m.rule] for m in result.matches))
            out["is_asset"].append(behaviour.is_asset)
            out["assets_1m"].append(behaviour.asset_count_1m)
            out["pages_1m"].append(behaviour.req_count_1m - behaviour.asset_count_1m)
            out["line"].append(number)
            out["rule"].append(result.score)
            out["status"].append(entry.status_code // 100)
            pattern = path_pattern(entry.path)
            out["pattern"].append(pattern_ids.setdefault(pattern, len(pattern_ids)))
            out["client"].append(client_ids.setdefault(entry.ip, len(client_ids)))
            out["time"].append(entry.timestamp.timestamp())
            if len(vectors) >= CHUNK:
                flush()
    flush()
    return {"lines": lines, "fired": fired, "patterns": list(pattern_ids),
            "columns": {k: np.asarray(v)
                        for k, v in out.items() if engine is not None or k not in MODEL_COLUMNS}}


def _scan_part(args: tuple) -> dict:
    return asyncio.run(_scan(*args))


def scan(path: Path, limit: int | None, models: Path | None, workers: int,
         profile: SiteProfile | None = None) -> dict:
    """Score the whole log and put the workers' rows back in log order."""
    jobs = [(path, limit, models, w, workers, profile) for w in range(workers)]
    if workers == 1:
        parts = [_scan_part(jobs[0])]
    else:
        with ProcessPoolExecutor(workers) as pool:
            parts = list(pool.map(_scan_part, jobs))
    names: dict[str, int] = {}
    for w, part in enumerate(parts):    # renumber, so numbers mean the same in every part
        ids = np.array([names.setdefault(p, len(names)) for p in part["patterns"]], dtype=int)
        columns = part["columns"]
        columns["pattern"] = ids[columns["pattern"].astype(int)]
        columns["client"] = columns["client"] * workers + w
    order = np.argsort(np.concatenate([p["columns"]["line"] for p in parts]))
    r = {k: np.concatenate([p["columns"][k] for p in parts])[order]
         for k in parts[0]["columns"]}
    seconds = float(r["time"][-1] - r["time"][0]) if len(order) else 0.0
    return {**r, "lines": sum(p["lines"] for p in parts), "days": max(seconds, 1) / 86400,
            "fired": sum((p["fired"] for p in parts), Counter()), "pattern_names": list(names)}


def _ranked(counts: Counter) -> list[tuple[str, int]]:
    """Most common first; ties by name, so the order never depends on the workers."""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.reallogs", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", type=Path)
    parser.add_argument("--models", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--limit", type=int, default=None, help="read at most N lines")
    parser.add_argument("--workers", type=int, default=1, help="processes to split the log over")
    parser.add_argument("--out", type=Path, default=DEFAULT_RESULT)
    args = parser.parse_args(argv)

    engine, reason = load_engine(args.models)
    if engine is None or engine.fusion is None:
        print(f"error: need exported models with a fusion: {reason}", file=sys.stderr)
        return 2

    r = scan(args.log, args.limit, args.models, max(args.workers, 1))
    n = len(r["rule"])
    print(f"{r['lines']} lines, {n} parsed, spanning {r['days']:.2f} days")
    if n == 0:
        return 0
    t = engine.thresholds
    rule_flagged = r["rule"] > 0
    flags = {
        "rules": rule_flagged,
        "random forest": r["random_forest"] >= t["random_forest"],
        "autoencoder": r["autoencoder"] >= t["autoencoder"],
        "isolation forest": r["isolation_forest"] >= t["isolation_forest"],
        "fused verdict": r["fused"] >= FUSED_ALERT,
    }
    alerts = {}
    print(f"\nAlerts ({', '.join(engine.fusion.inputs)} in the fused verdict):")
    print(f"  {'':<18} {'alerts':>9} {'per million requests':>21} {'per day':>9} "
          f"{'incidents/day':>14} {'no rule fired':>14}")
    for name, flagged in flags.items():
        count = int(flagged.sum())
        model_only = int((flagged & ~rule_flagged).sum())
        incidents = count_incidents(r["client"], r["time"], flagged)
        alerts[name] = {"count": count, "per_million": count / n * 1e6,
                        "per_day": count / r["days"], "incidents": incidents,
                        "incidents_per_day": incidents / r["days"],
                        "no_rule_fired": model_only}
        print(f"  {name:<18} {count:>9,} {count / n * 1e6:>21,.0f} "
              f"{count / r['days']:>9,.0f} {incidents / r['days']:>14,.0f} "
              f"{model_only if name != 'rules' else '':>14}")

    print("\nRules that fired (a request can match several):")
    for rule, count in _ranked(r["fired"]):
        print(f"  {rule:<22} {count:>9,}  {count / n:.3%} of requests")

    model_only = flags["fused verdict"] & ~rule_flagged
    top = _ranked(Counter({r["pattern_names"][i]: count for i, count in
                           Counter(r["pattern"][model_only].tolist()).items()}))[:15]
    print(f"\nFused alerts with no rule fired: {int(model_only.sum()):,} "
          f"({model_only.mean():.2%} of requests), the upper bound on false alarms")
    if model_only.any():
        print(f"  from known bots: {r['bot'][model_only].mean():.1%}; "
              f"status 4xx: {(r['status'][model_only] == 4).mean():.1%}")
        for pattern, count in top:
            print(f"  {count:>8,}  {pattern}")

    first = np.arange(n) < n // 2
    second_days = max(np.ptp(r["time"][~first]) / 86400, 1 / 86400)
    recal = {}
    print(f"\nAnomaly thresholds recalibrated on the first half "
          f"({int((first & ~rule_flagged).sum()):,} rule-clean lines), measured on the second:")
    for name in ANOMALY_MODELS:
        new = recalibrated_threshold(r[name], rule_flagged, first)
        second = ~first
        before = float((r[name][second] >= t[name]).mean())
        after = float((r[name][second] >= new).mean())
        per_day = count_incidents(r["client"], r["time"],
                                  second & (r[name] >= new)) / second_days
        recal[name] = {"simulator_threshold": t[name], "recalibrated_threshold": new,
                       "alert_rate_before": before, "alert_rate_after": after,
                       "incidents_per_day_after": per_day}
        print(f"  {name:<18} threshold {t[name]:.4f} -> {new:.4f}: alerts "
              f"{before:.2%} -> {after:.2%} of requests, "
              f"{per_day:,.0f} incidents/day")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "lines": r["lines"], "parsed": n, "days": r["days"], "alerts": alerts,
        "rules_fired": dict(_ranked(r["fired"])), "model_only_top_patterns": top,
        "recalibration": recal,
    }, indent=2) + "\n")
    print(f"saved {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
