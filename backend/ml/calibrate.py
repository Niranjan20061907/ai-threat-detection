"""
Learn a site profile from the first part of a site's log, then measure it on
the rest.

    python -m ml.calibrate <access.log> --asset-prefix /image [--workers 5]

What is learned, from the first half only:

  * two rate limits per IP and minute, one for pages and one for assets.
    Each is the lowest limit that would have raised at most
    --incidents-per-day incidents on that half, and never below the default.
    An analyst can say how many incidents they can handle; nobody can say
    what a normal request rate is.
  * the anomaly models' thresholds: the 99.5th percentile of the lines no
    rule flagged.

The second half is scored with the default detector and with the profile, and
both are reported side by side. The log has no labels, so this measures
workload, not detection. Only counts are printed or saved, never IPs or URLs.
"""

import argparse
import json
import sys
from pathlib import Path

import numpy as np

from app.core.detection.inference import load_engine
from app.core.detection.rules import MAX_REQUESTS_PER_MINUTE
from app.core.detection.severity import MEDIUM_THRESHOLD
from app.core.detection.site_profile import ANOMALY_MODELS, SiteProfile
from ml.reallogs import RULE_NAMES, count_incidents, recalibrated_threshold, scan
from ml.train import DEFAULT_OUT

DEFAULT_PROFILE = DEFAULT_OUT / "site-profile.json"
DEFAULT_REPORT = DEFAULT_OUT / "calibrate.json"


def learn_limit(clients: np.ndarray, times: np.ndarray, counts: np.ndarray, budget: float,
                floor: int = MAX_REQUESTS_PER_MINUTE) -> int:
    """
    The lowest per-minute limit whose alerts (count > limit) group into at
    most `budget` incidents. Bisects over the counts seen above the floor.
    """
    above = counts > floor
    c, t, n = clients[above], times[above], counts[above]
    options = np.r_[floor, np.unique(n)].astype(int)
    low, high = 0, len(options) - 1             # the highest option flags nothing
    while low < high:
        mid = (low + high) // 2
        if count_incidents(c, t, n > options[mid]) <= budget:
            high = mid
        else:
            low = mid + 1
    return int(options[low])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.calibrate", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", type=Path)
    parser.add_argument("--models", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--asset-prefix", action="append", default=[], metavar="/PATH",
                        help="a path that serves images or files without an extension "
                             "(repeatable)")
    parser.add_argument("--incidents-per-day", type=float, default=10.0)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--limit", type=int, default=None, help="read at most N lines")
    parser.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    parser.add_argument("--out", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args(argv)

    engine, reason = load_engine(args.models)
    if engine is None or engine.fusion is None:
        print(f"error: need exported models with a fusion: {reason}", file=sys.stderr)
        return 2
    try:
        bare = SiteProfile(asset_prefixes=tuple(args.asset_prefix))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # Pass 1: the default detector, models included.
    before = scan(args.log, args.limit, args.models, args.workers)
    n = len(before["rule"])
    if n < 2:
        print("error: not enough parsed lines to learn from", file=sys.stderr)
        return 1
    first = np.arange(n) < n // 2
    second = ~first
    learn_days, test_days = (max(float(np.ptp(before["time"][part])) / 86400, 1 / 86400)
                             for part in (first, second))

    # Pass 2: rules only, to count pages and assets apart (rates don't depend on limits).
    counts = scan(args.log, args.limit, None, args.workers, bare)
    asset = counts["is_asset"].astype(bool)
    budget = args.incidents_per_day * learn_days

    def limit(rows: np.ndarray, column: str) -> int:
        return learn_limit(counts["client"][rows], counts["time"][rows], counts[column][rows],
                           budget)

    profile = SiteProfile(
        asset_prefixes=bare.asset_prefixes,
        pages_per_minute=limit(first & ~asset, "pages_1m"),
        assets_per_minute=limit(first & asset, "assets_1m"),
        thresholds={m: recalibrated_threshold(before[m], before["rule"] > 0, first)
                    for m in ANOMALY_MODELS},
        learned_from={"lines": int(first.sum()), "days": round(learn_days, 2),
                      "incidents_per_day": args.incidents_per_day})
    profile.save(args.profile)
    print(f"learned from {int(first.sum()):,} lines ({learn_days:.2f} days): "
          f"{profile.pages_per_minute} pages and {profile.assets_per_minute} assets per minute; "
          + ", ".join(f"{k} {v:.4f}" for k, v in profile.thresholds.items()))

    # Pass 3: the calibrated rules. The model scores don't depend on the profile.
    after = scan(args.log, args.limit, None, args.workers, profile)
    model_scores = {m: before[m] for m in ("random_forest", *ANOMALY_MODELS)}
    site_verdict = engine.fusion.verdict(model_scores, after["rule"], models_alert_alone=False)

    rows = {
        "rules, any": (before["rule"] > 0, after["rule"] > 0),
        "rules, MEDIUM or higher": (before["rule"] >= MEDIUM_THRESHOLD,
                                    after["rule"] >= MEDIUM_THRESHOLD),
        "fused verdict": (before["fused"] >= MEDIUM_THRESHOLD,
                          site_verdict.score >= MEDIUM_THRESHOLD),
    }
    report: dict = {"profile": profile.to_dict(), "measured_lines": int(second.sum()),
                    "measured_days": test_days, "alerts": {}, "rules_fired": {},
                    "rules_fired_whole_log_default": dict(before["fired"])}
    print(f"\nMeasured on the other {int(second.sum()):,} lines ({test_days:.2f} days), per day:")
    print(f"  {'':<26}{'default':^24}{'with profile':^24}")
    print(f"  {'':<26}{'alerts':>12}{'incidents':>12}{'alerts':>12}{'incidents':>12}")
    for name, pair in rows.items():
        cells = []
        for label, flagged in zip(("default", "with profile"), pair, strict=True):
            hit = flagged & second
            cell = {"alerts_per_day": int(hit.sum()) / test_days,
                    "incidents_per_day": count_incidents(before["client"], before["time"],
                                                         hit) / test_days}
            report["alerts"].setdefault(name, {})[label] = cell
            cells += cell.values()
        print(f"  {name:<26}" + "".join(f"{c:>12,.0f}" for c in cells))

    print(f"\n  {'rule (all measured lines)':<26}{'default':>12}{'with profile':>14}")
    for label, r in (("default", before), ("with profile", after)):
        report["rules_fired"][label] = {
            name: int((r["rules_mask"][second].astype(int) >> bit & 1).sum())
            for bit, name in enumerate(RULE_NAMES)}
    for name in RULE_NAMES:
        a, b = (report["rules_fired"][k][name] for k in ("default", "with profile"))
        if a or b:
            print(f"  {name:<26}{a:>12,}{b:>14,}")

    # With the profile: which rules the remaining incidents come from, and
    # whether each rate limit kept to its budget on lines it never saw.
    mask = after["rules_mask"].astype(int)
    hits = {name: (mask >> bit & 1).astype(bool) & second for bit, name in enumerate(RULE_NAMES)}
    rate = hits.pop("RATE_ANOMALY")
    hits |= {"RATE_ANOMALY, pages": rate & ~asset, "RATE_ANOMALY, assets": rate & asset}
    report["incidents_per_day_by_rule"] = by_rule = {
        name: count_incidents(before["client"], before["time"], hit) / test_days
        for name, hit in hits.items() if hit.any()}
    print("\n  incidents per day with the profile, by rule:")
    for name, per_day in sorted(by_rule.items(), key=lambda item: -item[1]):
        print(f"  {name:<26}{per_day:>12,.1f}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"\nsaved {args.profile} and {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
