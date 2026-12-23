# Step 12: How a good score can be wrong, and how to test for it

A write-up of the method behind this project. The detector matters less than this question: **when an intrusion detector scores 0.999, how do you find out whether it learned the attacks?**

## Summary

- A random forest trained on simulated traffic scored **F1 0.999** on attack payloads it had never seen.
- A second forest, trained without careful attackers in its data, gets **the same 0.999** on an ordinary test set. It catches **1.2%** of attackers who browse like a normal user. The first catches **98.8%**. The ordinary test can't tell them apart.
- On a public dataset made by other people, forests that all look near-perfect in simulation flag anywhere from **3% to 70%** of normal requests, depending only on the random seed. I traced it to two facts about my simulator that have nothing to do with attacks.
- What held up outside the simulator: signature rules (narrow but precise), and anomaly models fitted to the site they watch.

All forest results here are over ten seeds. Everything is reproducible with the commands shown, except that the datasets have to be downloaded separately.

## The problem: shortcut learning

A model learns whatever separates the classes in its training data. If attackers in that data also happen to be noisy, "noisy" is a perfectly good answer, and a test set built the same way will agree. Geirhos et al. [1] call this **shortcut learning**: a decision rule that works on the benchmark and fails under conditions that matter. Arp et al. [2] list *spurious correlations* among ten common pitfalls in security machine learning, after reviewing 30 papers from top security conferences. Sommer and Paxson [3] argued in 2010 that intrusion detection is a harder setting for machine learning than most.

Simulated data makes it worse. Whoever writes the simulator decides, often without noticing, what attackers look like *apart from the attack*. Unseen payloads don't help: they test whether the model knows new payloads, not whether it's looking at payloads at all.

## Test 1: a probe that breaks the shortcut

**The idea.** Guess the shortcut, then build attackers who don't show it, and measure them separately.

**The suspicion.** The first forest's most important features were behaviour: error rate, failed logins, whether a referer was sent. In my simulator, attackers got errors 40% of the time and never sent a referer. "Noisy session" was enough to win.

**The probe.** *Stealth attackers* use a real browser's User-Agent, open pages, load assets, send referers, pause to read, and every few pages send one payload, which the site usually answers with 200. Only the payload requests count as attacks. Everything around them is normal.

**The experiment.** Same data, same session splits, same payload pools. The only difference is whether stealth sessions are in the training data:

```bash
cd backend && .venv/bin/python -m ml.probe      # ten seeds, about a minute
```

| Forest trained... | F1, ordinary test set | False alarms | Stealth payloads caught |
|---|---|---|---|
| **without** stealth attackers | 0.999 (0.998–0.999) | 0.04% | **1.2%** (0.0–6.7%) |
| **with** stealth attackers | 0.999 (0.998–0.999) | 0.03% | **98.8%** (96.8–99.3%) |

*Median (range) over ten seeds. 71,664 ordinary requests, 402 stealth payloads.*

The two models are indistinguishable on the number most people would report. One of them is useless against a patient attacker.

*This is a cleaner version of the Step 7 result, where recall was 68% before the fix. That was one run on an earlier simulator, with the rules' answers among the model's inputs. Those inputs could rescue payloads the rules already match, which hid part of the problem.*

**The fix was in the data**, not the model. The probe then became part of the quality gate: a retrain that drops below 80% stealth recall fails training, and the inference engine refuses to load it.

## Test 2: remove the inputs that contain the answer

**The suspicion.** Three inputs come straight from the rule engine: how many attack patterns matched, whether a header held an exploit, and whether the client is a known scanner. If the forest leans on them, "the model agrees with the rules" is circular.

**The experiment.** Train with and without them, and look at the attacks **no rule flags**. That's the only place a model can add anything.

| Forest trained... | Attacks no rule flags, caught | Stealth payloads caught |
|---|---|---|
| with the rules' answers | 94.3% (84.8–99.6%) | 87.8% (75.6–99.3%) |
| **without** | **99.6%** (99.0–99.8%) | **98.8%** (96.8–99.3%) |

*Median (range) over ten seeds, 1,114 attacks no rule flags. Same command as Test 1.*

**Removing information made the model better, on 10 of 10 seeds**, and much more stable. My reading: "a rule fired, so it's an attack" is right so often in training that the forest gives less weight to everything else, which is exactly what it needs when no rule fires. The shipped forest doesn't get these three columns.

## Test 3: someone else's data

Both tests above only find shortcuts I thought of. Data made by other people finds the rest. On CSIC 2010 [4], with 36,000 normal and 25,065 attack requests ([Step 11](11-outside-data.md)):

```bash
.venv/bin/python -m ml.transfer      # ten seeds, about a minute
```

| Simulator-trained forest | Recall | False alarms |
|---|---|---|
| All request columns | 9.7% (4.0–93.1%) | 27.8% (2.8–70.0%) |
| Without site-layout columns | 49.2% (48.5–57.6%) | 25.9% (25.9–28.4%) |

**Then test the cause, don't guess it.** Seeing that flagged requests are mostly `.jsp` pages only shows a correlation. Changing *one thing* about a normal request and scoring it again shows a cause:

| Change to a normal request | Flagged before | Flagged after | What the simulator had taught |
|---|---|---|---|
| file type: script → `.html` | 55.6% (5.6–100%) | 0.0% (0–55.6%) | all 4,381 script requests were attacks |
| method: POST → GET¹ | 100% (every seed) | 0% (every seed) | 71% of POSTs were attacks |

¹ In the forest without site-layout columns.

The second shortcut only became visible after removing the first. That's the general lesson: **removing one shortcut proves nothing about the next one.**

## Test 4: more than one seed

This one I learned by getting it wrong. Step 11 first reported a single run: 51% false alarms, falling to 3.7% once the layout columns were removed. Over ten seeds the first number ranges from 3% to 70%. The second came from a bug, a threshold sitting exactly on a score shared by 8,000 identical rows, which flipped with rounding ([details](11-outside-data.md#what-i-got-wrong-the-first-time)).

In simulation the same ten forests differ by 0.001 in F1. **Models that agree on the test set can disagree completely outside it**, so one good run on outside data says little, and so does one bad run.

## What an analyst would see

Per-request rates hide the workload, for two reasons.

**Base rates.** Axelsson [5] showed that when attacks are rare, false alarms dominate even with a low false-alarm rate. The best deployable model on CSIC, an autoencoder trained on the site's own normal traffic, has 98% precision on the test set, where 41% of requests are attacks, and a 0.61% false-alarm rate. If 0.1% of requests were attacks, only **6%** of its alerts would be real.

**Incidents.** An analyst handles incidents, not requests. Grouping alerts from one IP with gaps of up to 30 minutes, on 10.4 million real requests from an online shop:

| | Alerts per day | Incidents per day |
|---|---|---|
| Rules | 222,450 | 4,157 |
| Fused verdict | 32,573 | 10,632 |
| Autoencoder, recalibrated on the site | about 17,500 | 1,523 |

The order flips. The fused verdict raises seven times fewer alerts than the rules but 2.6 times more incidents, because the rules' alerts come in long bursts from few clients (one rate rule), while the forest's are scattered over many. Alert counts alone would have called the fused verdict the quieter one. All three are too many for a person to handle. The log has no labels, so these are workload numbers, not false-alarm rates.

## A checklist

1. **Look at what the model uses**, and ask whether an attacker could avoid it for free.
2. **Build a probe** for each shortcut you can think of, and report it as its own number. An average over the whole test set will hide it.
3. **Remove inputs that contain the answer**, and measure on the cases where the other detector is silent.
4. **Split by session**, not by row, or the model is tested on sessions it has already seen.
5. **Test on data you didn't make.** For each failure, change one thing and score it again.
6. **Repeat over several seeds** and report the range.
7. **Convert rates into alerts per day** at a realistic attack rate.
8. **Put the probe in the quality gate**, so a later retrain can't bring the shortcut back.

## Scope and limits

- **POST bodies are invisible.** nginx access logs don't record them, and 39.8% of CSIC's attacks are *only* in the body. Any log-based detector misses those by design. Catching them needs a WAF or a hook inside the application.
- **The probe is also simulated.** 98.8% means the forest handles *my idea* of a careful attacker. It's a lower bar than a real one.
- **Most behaviour features are untested outside the simulator.** CSIC has no IPs, sessions or times, and the real log has no labels.
- **CSIC 2010 is old and generated.** It tests transfer to someone else's assumptions, not to today's attacks.
- **The ten seeds vary the forest and the validation split**, not the simulated data itself.
- **None of these ideas is new.** Probes, ablations and base rates are known methods. What this project adds is a small, fully reproducible case where each one changes the conclusion.

## References

1. R. Geirhos, J.-H. Jacobsen, C. Michaelis, R. Zemel, W. Brendel, M. Bethge, F. A. Wichmann. "Shortcut learning in deep neural networks." *Nature Machine Intelligence* 2, 665–673, 2020. [doi:10.1038/s42256-020-00257-z](https://doi.org/10.1038/s42256-020-00257-z)
2. D. Arp et al. "Dos and Don'ts of Machine Learning in Computer Security." *31st USENIX Security Symposium*, 3971–3988, 2022. [usenix.org](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)
3. R. Sommer, V. Paxson. "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection." *IEEE Symposium on Security and Privacy*, 305–316, 2010. [doi:10.1109/SP.2010.25](https://doi.org/10.1109/SP.2010.25)
4. C. Torrano-Giménez, A. Pérez-Villegas, G. Álvarez. *HTTP dataset CSIC 2010.* Spanish National Research Council (CSIC).
5. S. Axelsson. "The base-rate fallacy and the difficulty of intrusion detection." *ACM Transactions on Information and System Security* 3(3), 186–205, 2000. [doi:10.1145/357830.357849](https://doi.org/10.1145/357830.357849)
