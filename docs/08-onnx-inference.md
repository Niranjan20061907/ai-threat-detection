# Step 8: ONNX export and the inference engine

## Goal

Run the trained models inside the live service without installing the training stack, prove the export didn't change them, and make sure a model problem can never take detection down.

## What was built

- `backend/ml/export.py`: `python -m ml.export` converts the three models to ONNX, writes `manifest.json`, and ends with a parity check against the originals.
- `backend/app/core/detection/inference.py`: `load_engine(model_dir)` and `InferenceEngine.predict(rows)`, which need only numpy and onnxruntime.
- `backend/ml/benchmark.py`: `python -m ml.benchmark` measures inference speed by batch size.
- `python -m app features access.log --line N --models backend/models` shows each model's score and verdict for one line.

## Why ONNX?

ONNX is a framework-neutral model format: a graph of standard operations. One runtime, **onnxruntime**, runs models that came from PyTorch *and* scikit-learn.

| Installed size | |
|---|---|
| PyTorch | 634 MB |
| scikit-learn | 47 MB |
| **onnxruntime** | **85 MB** |

The production service gets the small runtime; the training stack stays on the training machine. The dependency groups say so explicitly: `inference` (numpy, onnxruntime) is all the service needs, `ml` adds the training and export tools.

## How the export works

| File | Contents |
|---|---|
| `autoencoder.onnx` (44 KB) | the network **plus the error calculation**: input scaled features, output reconstruction error per row |
| `random_forest.onnx` (1.6 MB) | 200 trees → probability of attack |
| `isolation_forest.onnx` (1.7 MB) | 200 trees → scikit-learn's decision score |
| `manifest.json` | feature names + fingerprint, the scaler, each model's threshold, the quality-gate result, and a **SHA-256 of every file** |

**Why put the error calculation inside the autoencoder graph?** Then the service can't compute it differently from training (mean vs sum, a different axis). The graph *is* the definition.

**Why a manifest?** Everything the service needs is in one file, and nothing it doesn't (no training data, no PyTorch objects). The checksums let it refuse a file that was swapped, truncated or corrupted.

**Isolation forest conversion detail:** scikit-learn's decision function is `score_samples − offset`, and this project's anomaly score is `−score_samples`. The offset is saved in the manifest and the engine computes `−(decision + offset)`; the parity test proves it matches.

**Batch size is dynamic**: the graphs accept 1 row or 10,000.

## Why parity tests?

Exports can change a model without any error: a different float type, a layer left in training mode (BatchNorm and Dropout behave differently in training), a converter quirk. Nothing crashes; the scores just drift. So the tests compare ONNX scores with the original PyTorch and scikit-learn scores on real rows.

Measured on 5,000 test rows:

| Model | Largest difference | Rows differing by > 0.0001 |
|---|---|---|
| Random forest | 0.00000017 | 0% |
| Isolation forest | 0.00000026 | 0% |
| Autoencoder | 0.00000054 | 0% |

## Why graceful degradation?

A threat detector that's down detects nothing; one running on rules alone still catches most attacks. So `load_engine` **never raises**. It returns the engine, or `None` and a reason to log, when:

- onnxruntime isn't installed
- there's no manifest (models were never trained or exported)
- the feature-layout fingerprint doesn't match the code (models trained on another layout)
- a model file is missing, or its checksum doesn't match the manifest
- the models **failed the quality gate** at training time (can be overridden for experiments)
- onnxruntime can't load a file

## Why batching? Measured

| Batch size | Time per request | Requests per second |
|---|---|---|
| 1 | 1,105 µs | 905 |
| 10 | 119 µs | 8,422 |
| 50 | 42 µs | 23,536 (26× faster) |
| 1,000 | 25 µs | 39,662 (44× faster) |

Every call into onnxruntime has a fixed overhead (Python → C++ → back, input checks, thread hand-off). Scoring one request per call would cap the service at about 900 requests per second. This is the measured reason the live pipeline (Step 10) must score in batches.

## How it's tested

`tests/test_inference.py`:
- the export writes three ONNX files and a manifest with checksums
- **parity** for all three models against the originals
- one score per row per model; batch and single-row answers identical; flags use the saved thresholds; the wrong input width is rejected
- **degradation**: missing directory, fingerprint mismatch, a tampered file, a failed quality gate: each returns `None` with the right reason
- **the engine runs in a fresh Python process where `torch`, `sklearn`, `skl2onnx` and `joblib` can't be imported**

## A reality check on hand-written traffic

The labelled sample log from Step 0 is the only data in the project not produced by my simulator. Scoring all of it:

| | Attacks caught (of 21) | False alarms (of 11 normal) |
|---|---|---|
| Rules | 19 | 0 |
| Random forest | **20** | 0 |
| Isolation forest | 12 | 0 |
| Autoencoder | 20 | **4 (36%)** |

- **The autoencoder flags 4 of 11 hand-written normal requests**: a page view, Googlebot, a health check, and a search with an escaped quote. On simulated traffic its false-alarm rate was 0.45%. It learned what *my simulator's* normal traffic looks like, and real normal traffic is more varied. This is **distribution shift**, and it's the clearest evidence that the simulated metrics are optimistic.
- **The random forest misses only the open redirect**, because the simulator never generates open redirects: a model can't learn an attack type it never sees.
- **The random forest catches the first two brute-force attempts**, which the rules can't.
- **The isolation forest misses most single-request attacks**, consistent with Step 7.

## Limitations

- Distribution shift (above) is the biggest open problem; it calls for real or public data, and a threshold set from the deployment's own normal traffic.
- The models aren't yet used to *decide* anything: combining the rule score and the three model scores into one verdict is Step 9.
- The manifest checksums detect accidental or careless changes; they don't stop an attacker who can rewrite both the model and the manifest. That would need signed artefacts.
