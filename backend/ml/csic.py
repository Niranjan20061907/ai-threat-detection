"""
Evaluation on CSIC 2010, a public labelled dataset I didn't generate:

    python -m ml.csic [--csic ../data/external/csic2010] [--data ../data/generated]

CSIC 2010 (Torrano-Giménez, Pérez-Villegas, Álvarez; CSIC, Spain) has 36,000
normal training requests, 36,000 normal test requests and 25,065 anomalous
test requests to a Spanish online shop. It is generated traffic too, but
by other people, with other tools (Paros, w3af), against another app.

What it can and can't test:
  - It has no client IPs, sessions, status codes or times, so only the 25
    columns computed from the REQUEST LINE are used (URI_COLUMNS). The
    simulator-trained models in models/ can't be applied as they are.
  - A real access log never contains a POST body. So every request is scored
    twice: the "access-log view" (what nginx would log) and "with POST
    bodies" (the body appended to the query), an upper bound.

Methods compared, all on the same normal + anomalous test files:
  1. rules: the Step 2/4 rule engine, unchanged
  2. simulator-trained forest: a random forest trained on MY simulator's
     data using the 25 request-line columns, threshold chosen on simulator
     validation data. The real question: does what the simulator taught
     carry over? Plus a diagnostic: the same, with the site-layout columns
     removed (LAYOUT_COLUMNS), added after the first run showed why it fails.
  3. autoencoder / isolation forest trained on CSIC's normal training file,
     threshold at the 99.5th percentile of held-out normal requests: CSIC's
     intended protocol (only normal traffic needed)
  4. CSIC-trained forest: supervised, two folds split by attack group (a GET
     and a POST carrying the same payload stay together). An in-domain
     upper bound, not a deployable result: a real site has no labelled
     attacks of its own.

Then precision and alert volume at realistic attack rates (1% and 0.1%).
"""

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import numpy as np

from app.core.detection.rules import RuleEngine
from app.core.features.encoder import ENCODED_FEATURE_NAMES, encode
from app.core.features.extractor import extract_request_features
from app.core.features.window import WINDOW_FEATURE_NAMES, WindowFeatures
from app.core.ingestion.parsers import ParsedLogEntry
from ml.autoencoder import reconstruction_error, train_autoencoder
from ml.data import group_split, load_split
from ml.forests import isolation_score, train_isolation_forest, train_random_forest
from ml.metrics import best_f1_threshold, evaluate
from ml.scaling import RobustScaler
from ml.train import DEFAULT_DATA, NOVELTY_PERCENTILE

DEFAULT_CSIC = Path(__file__).resolve().parents[2] / "data" / "external" / "csic2010"
DEFAULT_OUT = Path(__file__).resolve().parents[1] / "models" / "csic.json"
FILES = ("normalTrafficTraining.txt", "normalTrafficTest.txt", "anomalousTrafficTest.txt")
METHODS = ("GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS")
ATTACK_RATES = (0.01, 0.001)

# Columns computed from the request line alone: method, path, query, encoding.
# Not the protocol (always HTTP/1.1 in CSIC), not status/size/time/UA/referer
# (absent or constant in CSIC), not the rule-derived or per-IP columns.
URI_COLUMNS: tuple[str, ...] = tuple(
    n for n in ENCODED_FEATURE_NAMES
    if n.startswith(("http_method=", "path_", "file_extension=", "query_"))
    or n in ("encoded_char_count_log", "decode_depth", "has_double_encoding"))
_URI_INDEX = [ENCODED_FEATURE_NAMES.index(n) for n in URI_COLUMNS]

# Columns that describe the SITE's URL layout (how long and deep its paths are,
# which file types it serves) rather than what a request carries. Added after
# the first CSIC run: the simulator-trained forest flagged every plain .jsp
# page, because my simulated site serves no .jsp pages and only its scanners
# ask for them. Dropping these is a diagnostic, chosen after seeing the
# result, and reported as such.
LAYOUT_COLUMNS: tuple[str, ...] = tuple(
    n for n in URI_COLUMNS
    if n.startswith("file_extension=") or n in ("path_length_log", "path_depth_log",
                                                "path_entropy"))
_PAYLOAD = [URI_COLUMNS.index(n) for n in URI_COLUMNS if n not in LAYOUT_COLUMNS]
_NO_HISTORY = WindowFeatures(**{n: 0 for n in WINDOW_FEATURE_NAMES})
_CSIC_TIME = datetime(2010, 1, 1, tzinfo=UTC)   # CSIC has no times; never used as a feature


@dataclass(frozen=True)
class CsicRequest:
    method: str
    url: str          # absolute, e.g. http://localhost:8080/tienda1/index.jsp?a=1
    body: str         # "" if none
    user_agent: str


def parse_csic(text: str) -> list[CsicRequest]:
    """Split a CSIC file into requests: request line, headers, blank line, body."""
    requests: list[CsicRequest] = []
    lines = text.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        parts = lines[i].split(" ")
        if len(parts) != 3 or parts[0] not in METHODS or not parts[2].startswith("HTTP/"):
            i += 1
            continue
        method, url = parts[0], parts[1]
        i += 1
        user_agent = ""
        while i < len(lines) and lines[i] != "":
            name, _, value = lines[i].partition(":")
            if name.lower() == "user-agent":
                user_agent = value.strip()
            i += 1
        i += 1                                   # the blank line after the headers
        body = ""
        if i < len(lines) and lines[i] and lines[i].split(" ")[0] not in METHODS:
            body = lines[i]
            i += 1
        requests.append(CsicRequest(method, url, body, user_agent))
    return requests


def to_entry(request: CsicRequest, include_body: bool) -> ParsedLogEntry:
    """The request as an access-log entry. include_body=False is what nginx would log."""
    url = urlsplit(request.url)
    query = url.query
    if include_body and request.body:
        query = f"{query}&{request.body}" if query else request.body
    target = url.path + (f"?{url.query}" if url.query else "")
    return ParsedLogEntry(
        ip="192.0.2.1", timestamp=_CSIC_TIME, method=request.method, path=url.path,
        query_string=query, protocol="HTTP/1.1", status_code=200, response_size=0,
        referer="", user_agent=request.user_agent,
        raw_line=f'"{request.method} {target} HTTP/1.1"')


def features(entries: list[ParsedLogEntry]) -> np.ndarray:
    rows = [encode(extract_request_features(e), _NO_HISTORY) for e in entries]
    return np.asarray(rows, dtype=np.float32).reshape(-1, len(ENCODED_FEATURE_NAMES))[
        :, _URI_INDEX]


def attack_groups(requests: list[CsicRequest]) -> list[str]:
    """Requests carrying the same parameters to the same page share a group."""
    keys = []
    for r in requests:
        entry = to_entry(r, include_body=True)
        params = tuple(sorted(parse_qsl(entry.query_string, keep_blank_values=True)))
        keys.append(f"{entry.path}|{params}")
    return keys


def precision_at(recall: float, false_alarm_rate: float, attack_rate: float) -> float:
    """Share of alerts that are real attacks when attacks are `attack_rate` of traffic."""
    hits = recall * attack_rate
    false = false_alarm_rate * (1 - attack_rate)
    return hits / (hits + false) if hits + false else 0.0


def _summary(y: np.ndarray, scores: np.ndarray, threshold: float) -> dict:
    m = evaluate(y, scores, threshold)
    false_alarms = m.fp / max(m.fp + m.tn, 1)
    return {"precision": m.precision, "recall": m.recall, "pr_auc": m.pr_auc,
            "false_alarm_rate": false_alarms,
            **{f"precision_at_{r:g}": precision_at(m.recall, false_alarms, r)
               for r in ATTACK_RATES},
            "false_alarms_per_million": false_alarms * 1e6}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.csic", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--csic", type=Path, default=DEFAULT_CSIC)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--epochs", type=int, default=40)
    parser.add_argument("--trees", type=int, default=200)
    args = parser.parse_args(argv)

    missing = [f for f in FILES if not (args.csic / f).is_file()]
    if missing:
        print(f"error: {args.csic} is missing {', '.join(missing)}", file=sys.stderr)
        return 2
    train_normal, test_normal, test_attack = (
        parse_csic((args.csic / f).read_text(encoding="latin-1")) for f in FILES)
    test = test_normal + test_attack
    y = np.r_[np.zeros(len(test_normal), int), np.ones(len(test_attack), int)]
    print(f"CSIC 2010: {len(train_normal)} normal training requests; test: "
          f"{len(test_normal)} normal + {len(test_attack)} attacks")

    # --- the dataset itself ---------------------------------------------------
    body_only = sum(1 for r in test_attack if r.body and not urlsplit(r.url).query)
    normal_keys = set(attack_groups(train_normal + test_normal))
    attack_keys = attack_groups(test_attack)
    both = sum(1 for k in attack_keys if k in normal_keys)
    print(f"  attacks whose parameters are only in a POST body: {body_only} "
          f"({body_only / len(test_attack):.1%}); an access log can't see those payloads")
    print(f"  attacks with exactly the same page + parameters as a normal request: {both} "
          f"({both / len(test_attack):.1%}); labelled differently, identical as logged")

    rng = np.random.default_rng(args.seed)
    results: dict[str, dict] = {}

    # --- 2. simulator-trained forest (same model for both views) -------------
    sim = load_split(args.data / "train")
    tr, va = group_split(sim.y, sim.sessions, 0.15, args.seed)
    Xs = sim.X[:, _URI_INDEX]
    sim_rf = train_random_forest(Xs[tr], sim.y[tr], args.seed, args.trees)
    sim_threshold = best_f1_threshold(sim.y[va], sim_rf.predict_proba(Xs[va])[:, 1])
    Xp = Xs[:, _PAYLOAD]
    sim_payload_rf = train_random_forest(Xp[tr], sim.y[tr], args.seed, args.trees)
    payload_threshold = best_f1_threshold(sim.y[va],
                                          sim_payload_rf.predict_proba(Xp[va])[:, 1])

    # --- 3. anomaly models: fitted per view below, on these normal rows ------
    order = rng.permutation(len(train_normal))
    held, fit = order[: len(order) * 15 // 100], order[len(order) * 15 // 100:]

    # --- 4. folds for the in-domain supervised upper bound -------------------
    unique = sorted(set(attack_keys))
    fold_of = dict(zip(unique, rng.permutation(len(unique)) % 2, strict=True))
    attack_fold = np.array([fold_of[k] for k in attack_keys])

    engine = RuleEngine()
    for view, include_body in (("access-log view", False), ("with POST bodies", True)):
        entries = [to_entry(r, include_body) for r in test]
        X = features(entries)
        rule_scores = np.array([engine.score(e).score for e in entries])
        normal_train_X = features([to_entry(r, include_body) for r in train_normal])

        scaler = RobustScaler.fit(normal_train_X[fit])
        S_fit = scaler.transform(normal_train_X[fit])
        S_held = scaler.transform(normal_train_X[held])
        S = scaler.transform(X)
        iso = train_isolation_forest(S_fit, args.seed, args.trees)
        iso_threshold = float(np.percentile(isolation_score(iso, S_held), NOVELTY_PERCENTILE))
        ae, _ = train_autoencoder(S_fit, S_held, epochs=args.epochs, seed=args.seed)
        ae_threshold = float(np.percentile(reconstruction_error(ae, S_held), NOVELTY_PERCENTILE))

        X_attack = X[len(test_normal):]
        csic_scores = np.zeros(len(test))
        normal_parts = []
        for fold in (0, 1):
            in_fold = attack_fold == fold
            model = train_random_forest(
                np.r_[normal_train_X, X_attack[in_fold]],
                np.r_[np.zeros(len(normal_train_X), int), np.ones(in_fold.sum(), int)],
                args.seed, args.trees)
            held_out = np.flatnonzero(~in_fold) + len(test_normal)
            csic_scores[held_out] = model.predict_proba(X[held_out])[:, 1]
            normal_parts.append(model.predict_proba(X[: len(test_normal)])[:, 1])
        csic_scores[: len(test_normal)] = np.mean(normal_parts, axis=0)

        results[view] = {
            "rules": _summary(y, rule_scores, 1e-9),
            "simulator-trained forest": _summary(
                y, sim_rf.predict_proba(X)[:, 1], sim_threshold),
            "  payload columns only (diagnostic)": _summary(
                y, sim_payload_rf.predict_proba(X[:, _PAYLOAD])[:, 1], payload_threshold),
            "autoencoder (CSIC normal)": _summary(
                y, reconstruction_error(ae, S), ae_threshold),
            "isolation forest (CSIC normal)": _summary(
                y, isolation_score(iso, S), iso_threshold),
            "CSIC-trained forest (upper bound)": _summary(y, csic_scores, 0.5),
        }

    for view, rows in results.items():
        print(f"\nTest set, {view}:")
        print(f"  {'':<36} {'precision':>9} {'recall':>7} {'PR-AUC':>7} {'false alarms':>12}")
        for name, m in rows.items():
            print(f"  {name:<36} {m['precision']:>9.3f} {m['recall']:>7.3f} "
                  f"{m['pr_auc']:>7.3f} {m['false_alarm_rate']:>11.2%}")

    print("\nAt a realistic attack rate (access-log view): share of alerts that are real")
    print(f"  {'':<36} " + " ".join(f"{f'{r:.1%} attacks':>13}" for r in ATTACK_RATES)
          + f" {'false alarms per 1M requests':>29}")
    for name, m in results["access-log view"].items():
        print(f"  {name:<36} " + " ".join(f"{m[f'precision_at_{r:g}']:>13.1%}"
                                          for r in ATTACK_RATES)
              + f" {m['false_alarms_per_million']:>29,.0f}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "uri_columns": list(URI_COLUMNS), "layout_columns": list(LAYOUT_COLUMNS),
        "body_only_attacks": body_only,
        "attacks_identical_to_normal": both, "results": results}, indent=2) + "\n")
    print(f"saved {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
