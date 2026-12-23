"""
Does the simulator-trained forest transfer to CSIC 2010, and is the file type
in the URL really what breaks it?

    python -m ml.transfer [--seeds 10]

ml.csic trains that forest once. One run can be luck, so this repeats it
over several seeds (the seed changes the forest AND the validation split
that sets its threshold) and reports the spread. For each seed:

  1. recall and false alarms on the CSIC test set, access-log view
  2. the same without the site-layout columns
  3. an intervention: take CSIC's normal requests for plain script pages
     (.jsp, no query), change ONLY the file-type columns to "page" (.html),
     and score them again. If the verdict flips, the file type caused it.
     Looking at which rows were flagged only shows a correlation.
  4. the same idea for the forest WITHOUT layout columns: take CSIC's normal
     POST requests, change ONLY the method to GET, and score them again

It also prints how often each file type and method is an attack in the
training data.
"""

import argparse
import json
import sys
from pathlib import Path

import numpy as np

from app.core.features.encoder import ENCODED_FEATURE_NAMES
from ml.csic import (
    DEFAULT_CSIC,
    FILES,
    LAYOUT_COLUMNS,
    URI_COLUMNS,
    features,
    parse_csic,
    to_entry,
)
from ml.data import group_split, load_split
from ml.forests import train_random_forest
from ml.metrics import best_f1_threshold
from ml.train import DEFAULT_DATA

DEFAULT_OUT = Path(__file__).resolve().parents[1] / "models" / "transfer.json"
_INDEX = [ENCODED_FEATURE_NAMES.index(n) for n in URI_COLUMNS]
_PAYLOAD = [i for i, n in enumerate(URI_COLUMNS) if n not in LAYOUT_COLUMNS]
_FILE_TYPES = {n.split("=")[1]: i for i, n in enumerate(URI_COLUMNS)
               if n.startswith("file_extension=")}
_METHODS = {n.split("=")[1]: i for i, n in enumerate(URI_COLUMNS)
            if n.startswith("http_method=")}


def with_file_type(X: np.ndarray, file_type: str) -> np.ndarray:
    """The same requests with only the file-type columns changed."""
    changed = X.copy()
    changed[:, list(_FILE_TYPES.values())] = 0
    changed[:, _FILE_TYPES[file_type]] = 1
    return changed


def as_get(X: np.ndarray) -> np.ndarray:
    """The same requests with only the method changed to GET."""
    changed = X.copy()
    changed[:, list(_METHODS.values())] = 0
    changed[:, _METHODS["GET"]] = 1
    return changed


def attack_share(X: np.ndarray, y: np.ndarray,
                 columns: dict[str, int]) -> dict[str, tuple[int, float]]:
    """value -> (rows, share that are attacks), for the values that occur."""
    out = {}
    for name, column in columns.items():
        rows = X[:, column] > 0
        if rows.any():
            out[name] = (int(rows.sum()), float(y[rows].mean()))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.transfer", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--csic", type=Path, default=DEFAULT_CSIC)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--seeds", type=int, default=10)
    parser.add_argument("--trees", type=int, default=200)
    args = parser.parse_args(argv)

    missing = [f for f in FILES if not (args.csic / f).is_file()]
    if missing:
        print(f"error: {args.csic} is missing {', '.join(missing)}", file=sys.stderr)
        return 2
    normal, attacks = (
        features([to_entry(r, include_body=False)
                  for r in parse_csic((args.csic / f).read_text(encoding="latin-1"))])
        for f in FILES[1:])
    plain_script = normal[(normal[:, _FILE_TYPES["script"]] > 0)
                          & (normal[:, URI_COLUMNS.index("query_length_log")] == 0)]

    sim = load_split(args.data / "train")
    X = sim.X[:, _INDEX]
    normal_post = normal[normal[:, _METHODS["POST"]] > 0]
    shares = {"file type": attack_share(X, sim.y, _FILE_TYPES),
              "method": attack_share(X, sim.y, _METHODS)}
    for kind, values in shares.items():
        print(f"Simulator training data, by {kind}:")
        for name, (rows, share) in values.items():
            print(f"  {name:<10} {rows:>7,} rows  {share:>6.1%} attacks")
    print(f"\nCSIC normal test requests: {len(normal):,}; "
          f"plain script pages among them: {len(plain_script):,}; POST: {len(normal_post):,}")

    runs = []
    print(f"\n{'':<6} {'all columns':^20} {'plain script pages':^19}  "
          f"{'no layout columns':^20} {'normal POSTs':^17}")
    print(f"{'seed':<6} {'false al.':>10} {'recall':>9} {'flagged':>9} {'as .html':>9}  "
          f"{'false al.':>10} {'recall':>9} {'flagged':>8} {'as GET':>8}")

    def show(label, r: dict) -> None:
        print(f"{label:<6} {r['false_alarms']:>10.2%} {r['recall']:>9.1%} "
              f"{r['script_flagged']:>9.1%} {r['script_as_page_flagged']:>9.1%}  "
              f"{r['payload_false_alarms']:>10.2%} {r['payload_recall']:>9.1%} "
              f"{r['post_flagged']:>8.1%} {r['post_as_get_flagged']:>8.1%}")

    for seed in range(args.seeds):
        tr, va = group_split(sim.y, sim.sessions, 0.15, seed)

        def fit(columns, tr=tr, va=va, seed=seed):
            model = train_random_forest(X[tr][:, columns], sim.y[tr], seed, args.trees)
            threshold = best_f1_threshold(sim.y[va], model.predict_proba(X[va][:, columns])[:, 1])
            return lambda A: (float((model.predict_proba(A[:, columns])[:, 1] >= threshold).mean())
                              if len(A) else 0.0)

        full, payload = fit(list(range(X.shape[1]))), fit(_PAYLOAD)
        run = {"seed": seed,
               "false_alarms": full(normal), "recall": full(attacks),
               "payload_false_alarms": payload(normal), "payload_recall": payload(attacks),
               "script_flagged": full(plain_script),
               "script_as_page_flagged": full(with_file_type(plain_script, "page")),
               "post_flagged": payload(normal_post),
               "post_as_get_flagged": payload(as_get(normal_post))}
        runs.append(run)
        show(seed, run)
    summary = {}
    for label, pick in (("median", np.median), ("min", np.min), ("max", np.max)):
        s = {k: float(pick([r[k] for r in runs])) for k in runs[0] if k != "seed"}
        summary[label] = s
        show(label, s)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"attack_share": shares, "runs": runs,
                                    "summary": summary}, indent=2) + "\n")
    print(f"saved {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
