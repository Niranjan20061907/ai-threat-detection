# Step 13: Calibrating to one site

## Goal

[Step 11](11-outside-data.md) ran the detector on 10.4 million real requests and found it would bury an analyst: about 222,000 rule alerts a day, mostly from one fixed threshold, plus a forest that had learned my simulated site instead of attacks. Building a live service on that would only display the noise faster.

This step gives the detector what it was missing: a **site profile**, learned from the site's own first days of traffic.

## What changed

| | Without a profile | With a profile |
|---|---|---|
| Rate rule | more than 100 requests a minute from one IP | separate limits for **pages** and **assets**, learned from the site |
| Error-rate rule | icons that browsers request by themselves don't count | same |
| Forest | can raise an alert alone | can raise a request some rule flagged, but **can't alert alone** |
| Anomaly thresholds | from simulated traffic | recalibrated and stored in the profile, not used for alerts |

Code: `path_class.py`, `site_profile.py`, `rules.py`, `fusion.py`, `ml/calibrate.py`.

### Pages and assets

One product page loads dozens of images, so counting every request the same makes a normal visitor look like a flood. A request is an **asset** if it's a GET or HEAD with a static file extension, or under a path the owner names (`--asset-prefix /image`; this shop serves images from `/image/123`, with no extension). Everything else is a page.

An attacker could try to hide a flood as assets, so assets have a limit too, and `/image/../admin` is resolved before it's classified.

### Learning a limit from a budget

Nobody can say what a normal request rate is for their site. Anyone can say **how many incidents a day they can handle**. So each limit is the lowest one that would have raised at most 10 incidents a day on the learning half, and never below the old 100.

### Icons

Browsers ask for `/favicon.ico` and `/apple-touch-icon*.png` whether or not they exist. These requests now leave the error ratio completely, both as errors and as requests. The second part matters: otherwise an attacker could mix in successful icon requests to dilute a burst of 404s.

On the whole real log, this alone took the error-rate rule from 73,574 hits to **20,684**. It doesn't depend on the site, so it applies with or without a profile. Rebuilding the simulated dataset with it gives identical files, so earlier results are unaffected.

## Results

```bash
cd backend && .venv/bin/python -m ml.calibrate ../data/external/zanbil/access.log --asset-prefix /image --workers 5
```

Learned from the first 5,182,538 lines (2.34 days): **142 pages and 378 assets** a minute. Measured on the other 5,182,538 lines (2.35 days), per day:

| | Default: alerts | Default: incidents | With profile: alerts | With profile: incidents |
|---|---|---|---|---|
| Rules, any severity | 196,090 | 2,648 | 11,689 | **444** |
| Rules, MEDIUM or higher | 2,702 | 183 | 2,702 | 183 |
| **Fused verdict** | 32,260 | 10,221 | 7,547 | **295** |

An incident is a run of alerts from one IP with gaps of at most 30 minutes.

**The budget held on unseen traffic.** The page limit raised 9.4 incidents a day on the second half and the asset limit 7.7, against a budget of 10 each. The rate rule went from 450,649 hits to 13,597, and no other rule changed.

## What it costs

The real log has no labels, so it can't show what the profile misses. The simulated test set can (fused verdict, 76,643 requests):

| | Models may alert alone | They may not |
|---|---|---|
| Recall | 99.96% | **94.2%** |
| Stealth attackers caught | 99.8% | **70.7%** |
| Attacks no rule flags, caught | 99.6% | **0%** |
| False alarms | 0.02% | 0.002% |

That's a large loss, and it's the point where I had to choose. The forest's extra catches are real *on the simulated site*. On CSIC, the same kind of forest flagged 3–70% of normal requests depending on the seed. On this shop it raised about 10,000 incidents a day that nobody could review. A detection that arrives among 10,000 others isn't a detection.

So on a new site, for now, **the alerts come from the rules**, and the forest only changes how urgent they are. Most of the drop in fused incidents comes from this one decision, not from anything clever. Getting the forest's catches back needs labelled traffic from the site itself.

The rate rule also lost some sensitivity: a client sending 101–142 page requests a minute used to be flagged and no longer is.

## How it's tested

- `test_site_profile.py`: path classes, including attempts to hide behind an asset prefix; a page full of images isn't a flood, but floods of pages and of assets both are; missing icons aren't an error burst; icons can't dilute a real one; a model alone can't alert but can still raise a rule; broken profiles are refused
- `test_calibrate.py`: the limit is the lowest that fits the budget; a flood in the second half doesn't leak into what's learned; no IPs in any output
- `test_cli.py`: `scan --site-profile`

417 tests.

## Limitations

- **The second half isn't a fully independent test.** I found these problems on this same log in Step 11, including that `/image` serves images. The budget rule and the other design choices were fixed before measuring, but a second site's log would be the real test.
- **One site, under 5 days.** No weekend-versus-weekday or sale-day check.
- **Attacks during learning raise the limits.** Someone who floods the site while it's being learned teaches the profile that floods are normal. The profile should be reviewed by a person and learned again after an incident.
- **295 incidents a day is still a lot for one person.** The biggest sources left are the error-rate rule (about 204 a day), brute force (104) and double encoding (97). I haven't looked into how many are real.
- **`scan --site-profile` applies the rate limits only.** The CLI's scan runs the rules, not the models. The live service will need the rest.
