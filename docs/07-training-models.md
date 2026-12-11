# Step 7: Training and evaluating the three models

## Goal

Train three models that fail in different ways, evaluate them without fooling myself, and stop a bad model from ever being deployed.

## What was built

All in `backend/ml/`:

| File | What it does |
|---|---|
| `data.py` | loads a dataset (refusing one built for another feature layout); splits validation off **by whole session** |
| `scaling.py` | robust scaler: (x − median) / IQR, saved as plain JSON |
| `forests.py` | random forest (supervised) and isolation forest (trained on normal traffic only) |
| `autoencoder.py` | PyTorch autoencoder 61 → 32 → 16 → **8** → 16 → 32 → 61, trained on normal traffic only |
| `metrics.py` | precision, recall, F1, PR-AUC; best-F1 threshold |
| `train.py` | `python -m ml.train`: trains, picks thresholds, evaluates, applies the quality gate, saves artefacts and a run record |

## Why three models?

They fail differently:

| Model | Learns from | Good at | Weak at |
|---|---|---|---|
| Random forest | labelled attacks and normal traffic | precise on attack types it was shown; explains itself with feature importance | attacks unlike anything in training |
| Isolation forest | normal traffic only | unusual *behaviour*; needs no attack labels | a single malicious request inside normal behaviour |
| Autoencoder | normal traffic only | anything that doesn't resemble normal requests | false alarms on unusual-but-legitimate traffic |

**Random forest**: many decision trees, each trained on a random sample of rows and features; they vote. `class_weight="balanced"` makes mistakes on the rare class cost more. I deliberately did **not** also use SMOTE (synthetic oversampling): doing both corrects the imbalance twice, and SMOTE invents rows "between" real ones, which for behaviour features can describe sessions that can't exist.

**Isolation forest**: random trees that split on random values. Unusual rows are isolated after only a few splits, so a short average path means an anomaly.

**Autoencoder**: learns to reproduce normal traffic through an 8-number bottleneck, which forces it to learn the *patterns* of normal requests instead of copying them. A request it rebuilds badly (high **reconstruction error**) doesn't resemble normal traffic. Training uses MSE loss, AdamW, BatchNorm, Dropout 0.1, gradient clipping and early stopping on validation loss; the seed is fixed and a test checks two runs are identical.

## Why evaluate this way?

**Validation split by session, not by row.** Rows from one session share their window features. A random row split puts a scanner on both sides, so the model is tested on rows it has effectively already seen.

**Scaler fitted on training rows only.** Fitting it on everything leaks test information into training. Median and IQR instead of mean and standard deviation because attack traffic is full of extreme values that distort a mean; columns with zero IQR (rare flags) keep scale 1.

**Thresholds chosen on validation, never on test.** Choosing on the test set is tuning on the exam answers.
- Random forest: the threshold with the best validation F1.
- Autoencoder and isolation forest: the **99.5th percentile of normal validation traffic**. This fixes the false-alarm rate at about 0.5% by design instead of guessing at attacks; a test checks the threshold really means that.

**PR-AUC, not accuracy.** When 1% of traffic is attacks, "always normal" is 99% accurate and useless. A test demonstrates exactly that. PR-AUC measures how well the scores rank attacks above normal traffic across all thresholds.

**The test set is used once.** It's a separate simulation with attack payloads never seen in training, used only for the final report.

## The most important result: catching shortcut learning

The first random forest scored **F1 0.999** on attack payloads it had never seen. That was too good. Its top features were *behaviour*: error rate, auth failures, `has_referer`. It looked like it was recognising noisy **sessions**, not malicious **requests**.

So I wrote a probe: **stealth attackers** who browse like a normal user (real pages, assets, referers, reading time) and slip in one payload every few pages, which the app answers with 200.

| On stealth attackers | Before | After adding them to training |
|---|---|---|
| Rules | 81.5% | 81.5% |
| Random forest | **68.4%** | **96.2%** |
| Autoencoder | 73.0% | 61.4% |
| Isolation forest | 0.9% | 0.3% |

The simulator had made attackers too easy: they got errors 40% of the time and never sent a referer, so "noisy session = attack" was enough. The fix was in the **data**, not the model: stealth attackers are now in both splits, and injection attempts mostly get 200 responses like real applications return. Stealth recall is reported for every model and is **part of the quality gate**, so a future retrain can't quietly regress to the shortcut.

## Results on the test set

77,629 requests from a separate simulation, with unseen payloads:

| | Precision | Recall | PR-AUC | False alarms | Stealth attackers | 730 attacks the rules miss |
|---|---|---|---|---|---|---|
| Rules | 0.998 | 0.957 | 0.965 | 0.05% | 80.5% | — |
| Random forest | 1.000 | 0.996 | 1.000 | 0.00% | 94.9% | 92.5% |
| Autoencoder | 0.984 | 0.989 | 0.999 | 0.45% | 54.3% | 93.3% |
| Isolation forest | 0.978 | 0.719 | 0.974 | 0.45% | 0.4% | 49.5% |

What this shows: the models catch more than 90% of the attacks every rule misses, with almost no extra false alarms (rules + forest: 0.05%). The isolation forest is weak on single malicious requests and will get the lowest weight when scores are combined.

What it doesn't show: real-world performance. These are simulated numbers, and Step 8's check on hand-written traffic shows they're optimistic.

## The quality gate and run records

`python -m ml.train` exits with an error unless the random forest reaches, on the test set: **F1 ≥ 0.80, PR-AUC ≥ 0.85 and stealth recall ≥ 0.80**. Retraining will later be automatic, and the gate stops a bad retrain from replacing a working model. Every run appends its parameters and metrics to `runs.jsonl`, so runs are compared rather than remembered.

## How it's tested

`tests/test_training.py`: whole sessions on one side of the split; both classes in validation; scaler maths and JSON round trip; metrics on a hand-computed example; "always normal" scoring 99% accuracy but zero recall; forest PR-AUC; isolation forest ranking attacks higher; autoencoder learning and flagging attacks; reproducibility; the command saving artefacts, a run record and a gate verdict; refusing a dataset with another feature layout.
