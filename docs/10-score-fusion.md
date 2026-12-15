# Step 10: Score fusion

## Goal

Turn the rule score and three model scores into **one verdict per request** (a score and a severity), and decide by measurement, not by habit, which models the verdict should use.

## What was built

| File | What it does |
|---|---|
| `app/core/detection/fusion.py` | puts scores on one scale, combines them, applies the signature override; numpy only, runs in the service |
| `ml/fusion.py` | `python -m ml.fusion`: chooses the inputs by cross-validation, fits the combination, reports on the test set |
| `ml/build_dataset.py` | now saves each row's rule **score** (before: only whether a rule fired) |
| `inference.py`, `export.py` | the fusion travels in the ONNX manifest; `engine.verdict(rows, rule_scores)` |
| `app/__main__.py` | `features --models` prints the fused verdict |

## How it works

### 1. One scale

The scores can't be averaged as they are: the forest gives a probability, the autoencoder a reconstruction error, the isolation forest an isolation score, each with its own threshold. Each becomes "how far past its own threshold":

| Input | On the common scale |
|---|---|
| random forest | logit(p) − logit(threshold) |
| autoencoder | log(error / threshold) |
| isolation forest | log(score / threshold) |
| rules | the rule score as is (0 = no match) |

Every model **at its threshold maps to 0**, above it is positive, below negative.

### 2. A logistic regression, fitted on validation data

A logistic regression learns one weight per input plus an intercept and outputs a probability of attack. It's fitted on the **validation** rows, not the training rows. The models were trained on the training rows, so their scores there are over-confident, and the fusion would learn to trust them too much. This is called stacking.

The fitted weights: **forest +2.15, rules +0.98, intercept +0.02**.

### 3. The signature override

If a critical rule matched (score ≥ 0.85: SQL injection, command injection, Log4Shell), the final score is at least that rule score. The models can raise a confirmed signature, never lower it. This was a requirement from Step 9: the forest no longer reads the rules' answers, and must not be able to outvote them.

### 4. Choosing the inputs: does each model earn its place?

Three candidate sets, compared by 5-fold cross-validation **on validation rows, with folds grouped by session**, scored by **log loss** (it rewards both ranking and calibrated probabilities). The decision rule was fixed before looking at any result: **the smallest set whose log loss is within 2% of the best.**

| Candidate | Cross-validated log loss |
|---|---|
| **rules + forest** | **0.0016 ← chosen** |
| rules + forest + autoencoder | 0.0017 |
| rules + all three | 0.0017 |

So neither the autoencoder nor the isolation forest is in the verdict.

**How to read that honestly.** A log loss of 0.0016 means the forest is already nearly perfect on simulated data, so *nothing* can add to it here. The autoencoder's purpose is attacks unlike anything in training, and a simulator that generated the training data can't produce those. "Leave them out" is the right decision **on this data**; Step 11 re-tests it on data I didn't generate. Both models are still trained, exported and scored, so putting them back is one command.

## Results

Test set: 76,643 requests, separate simulations, unseen payloads. Fused verdicts flag at score ≥ 0.5.

| | Precision | Recall | False alarms | Stealth attackers | Rule misses caught |
|---|---|---|---|---|---|
| Rules alone | 0.998 | 0.942 | 0.06% | 70.6% | — |
| Forest alone | 0.999 | 0.999 | 0.03% | 98.8% | 99.6% |
| **Fused (rules + forest + override)** | **0.999** | **1.000** | **0.03%** | **99.8%** | **99.6%** |
| Fused, without the override | 0.999 | 0.999 | 0.03% | 99.0% | 99.6% |

The override changed 311 test scores and raised stealth recall from 99.0% to 99.8% without adding false alarms.

**On the hand-labelled sample** (32 lines my simulator didn't write): the fused verdict catches **all 21 attacks, all HIGH**. The only false alarm is still the favicon request from Step 9, now at 0.54 (MEDIUM); the other 10 normal requests are LOW. The override didn't trigger here: the models already agreed with every critical rule.

## How it's tested

- `test_fusion.py` (11): every model at its threshold maps to 0; above/below have the right sign; extreme scores stay finite; the logistic maths on a hand-computed example; a critical signature wins when the models disagree; the models can still raise it; a non-critical rule isn't an override; severities; JSON round trip; unknown inputs rejected
- `test_fit_fusion.py` (4): the choice rule both ways; the fit trusts an informative score and ignores noise; the command chooses, fits, saves and reports
- `test_inference.py`: the fusion is exported and used; a critical signature survives the engine; models exported before Step 10 still load; a broken fusion is refused with a reason, not raised; `features --models` prints the verdict

## Limitations

- **Calibrated to the simulator's attack rate.** About 22% of simulated traffic is attacks, so a fused 0.5 means "50% likely at that rate". At a realistic rate the same score means far less. Step 11 measures alert volume at realistic rates.
- **The model choice rests on simulated data**, where the forest is near perfect (see above).
- The override threshold (0.85) and the severity cut-offs (0.5, 0.7) are still hand-picked.
