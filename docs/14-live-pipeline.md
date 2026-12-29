# Step 14: The live pipeline

## Goal

Until now the detector read finished log files. This step makes it follow a log **while nginx is writing it**, and keep going through rotation, restarts, overload and broken dependencies.

```bash
python -m app watch /var/log/nginx/access.log --models models --site-profile models/site-profile.json \
    --state watch.json --alerts alerts.jsonl
```

## How it works

```
read ──queue──▶ analyse ──queue──▶ score ──queue──▶ emit
tailer          parse, windows,    ML models,       alerts, incidents,
                rules              in batches       saved position
```

Each stage is one asyncio task, so requests stay in log order, which the per-IP windows need. The models run in a thread, because onnxruntime releases Python's lock while it calculates.

### Queues are bounded

If the models can't keep up, their queue fills and the stage before waits, all the way back to the tailer. The backlog stays **in the log file on disk**, not in memory, and nothing is dropped. With an unbounded queue, a traffic flood would become a memory problem.

### Batches with a deadline

Scoring many requests in one call is much cheaper per request (Step 8). But waiting for a full batch on a quiet site would delay alerts, so a batch goes out when it has 64 requests **or** its first one has waited 50 ms.

### Following the file

| What happens | What the tailer does |
|---|---|
| Half a line is there | waits for its newline |
| `access.log` becomes `access.log.1` | nginx keeps writing to the renamed file until it's told to reopen, so the old file is read until it's been quiet for 5 seconds, then the new one |
| The file is truncated in place | starts again at the beginning |
| We were stopped, and the log rotated several times | finds the old file by inode and first bytes, and reads all files in order |
| The old file was compressed or deleted | says that lines were missed, and reads the current file |

### Crashes repeat, they never skip

The position is saved only **after** a line's alert was written. After a crash some lines are read again. Saving it earlier would skip them silently, which is worse for a detector. Each line's ID comes from its file, offset and text, so a repeated alert has the same ID, and Redis doesn't count a repeated request twice.

### When something breaks

| Problem | What happens |
|---|---|
| Models missing, failing, or returning NaN | rule scores are used |
| Redis unreachable | signatures still run, without per-IP history |
| One line causes an unexpected error | it's counted and skipped. If a line could stop the detector, attackers would send that line first |
| Alerts can't be **written** | the pipeline stops with an error, and the position isn't moved past the lost alert |

The first three are counted and reported at the end.

### Alerts and incidents

The terminal shows an **incident** once, and again only if it gets more severe. The `--alerts` file gets every alert as one JSON object per line, with its incident ID. An incident is the same as in Steps 11–13: one IP, gaps of at most 30 minutes.

The models can't alert alone here, with or without a site profile, for the reasons in [Step 13](13-site-calibration.md).

Request text is written by attackers, so control codes are replaced before it reaches the terminal.

## Results

**Same verdicts as the batch evaluation.** On the first 150,000 lines of the real log, with the site profile, the pipeline and the Step 13 evaluator raised the same 144 alerts in 29 incidents, with a score difference of exactly 0.

Speed, on a laptop, in one process with in-memory history (`python -m ml.live_benchmark`):

| | Requests per second |
|---|---|
| Rules only, simulated traffic | 22,280 |
| Rules + models, simulated traffic | 4,497 |
| Rules + models, first 150,000 lines of the real log | about 3,500 |
| Rules + models, 8,000 requests from **one** IP in a minute | **911** |

For comparison, the real shop's busiest second had 368 requests, and its busiest minute averaged 78 a second.

Time from the line being written to the alert, rules + models:

| Requests per second | Median | 99% | Worst |
|---|---|---|---|
| 25 | 208 ms | 285 ms | 286 ms (10 alerts) |
| 500 | 165 ms | 294 ms | 295 ms |
| 2,000 | 201 ms | 307 ms | 320 ms |

Most of that is the pipeline looking at the file four times a second.

## Two problems that only show up live

**One IP could slow everyone's detection.** Every request looks at its IP's history, up to 5,000 events. With a full history that took 3.4 ms per request, so a flood from one IP could delay the alerts for every other attacker. Most of the time went into `statistics.mean` and `pstdev`, which calculate with exact fractions. Using `math.fsum` and finding window edges by binary search brought it to 1.25 ms. The rebuilt training and test sets are **bit-for-bit identical**, so earlier results still hold.

**The in-memory history never forgot anyone.** It dropped old events only when the same IP came back, so a service running for weeks would have grown with every visitor. Idle IPs are now removed after 15 minutes, as Redis already did.

## How it's tested

- `test_tailer.py`: half lines, split characters, endless lines, rotation, late writes to the renamed file, truncation, and restarts after one to three rotations
- `test_pipeline.py`: same verdicts as line-by-line scoring; any queue and batch size gives the same alerts in the same order; a slow stage holds the reader back; every row of the "something breaks" table; a real process killed with SIGTERM and SIGKILL in the middle of 6,000 attacks loses none of them
- `test_window.py`: the faster maths against Python's `statistics` module; idle IPs are forgotten

464 tests.

## Limitations

- **A big enough flood still causes delay.** One IP sending more than about 900 requests a second builds a backlog. Nothing is lost, but alerts come late. The fix is to update the window numbers step by step instead of recalculating them.
- **Speed with Redis isn't measured.** The Redis store is only tested against a fake one. It fetches an IP's whole history on every request, so it will be slower, most of all in a flood. [Step 16](16-docker-and-demo.md) measures and fixes that.
- **Without `--redis`, a restart forgets per-IP history.** Someone in the middle of a brute-force run starts from zero.
- **Open incidents live in memory.** After a restart, a running attack is shown as a new incident. [Step 15](15-api-and-dashboard.md) fixes that with `--db`.
- **One log, one process.** Several web servers would need a shared Redis, and one of these for each log.
- **"Never skips" covers a killed process, not a power cut.** Files aren't forced to disk after every alert.
- **The profile's anomaly thresholds still aren't used.** Only the rules and the forest feed the verdict; the other models' scores are written to the alerts file as information.
