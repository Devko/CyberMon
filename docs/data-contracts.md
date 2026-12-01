# Data contracts: pipeline → site

The pipeline writes these files into `site/data/`. The site reads ONLY these
files, at these paths, with exactly these shapes. Committed sample files
conform to the contracts and carry `"sample": true` in `meta.json`; the
pipeline's first real run overwrites them and sets `"sample": false`.

General rules:
- All files carry `"generated_at"` (ISO-8601 UTC).
- Percentages are 0–100 floats (not 0–1), rounded to 1 decimal.
- CVSS scores are 0.0–10.0 floats, 1 decimal.
- Years are integers. Series are sorted ascending by year/date.
- The pipeline must validate its own output against these shapes before
  writing (see `pipeline/contracts.py` — single source of truth as JSON
  Schema; site does not validate).

Pace projections (optional `"projection"` key): exactly four files —
`volume_curve.json`, `nine_eight_flood.json`, `cna_concentration.json`,
`breach_ledger.json` —
may carry a full-year pace projection for the partial current year:
`projected = round(count / elapsed)`, where `elapsed` = day-of-year ÷
days-in-year (UTC, leap-year aware) at `generated_at`. `elapsed` ships in
the block, rounded to **3** decimals — a documented exception to the
1-decimal float rule. The key is ABSENT when `elapsed` < 0.125 (before
roughly mid-February a pace is noise; the divisor is too small) or when
the current year has no records to pace — consumers must treat absence as
"no projection", never as zero. `projection.year` always equals the
`generated_at` year. Projections exist ONLY for flow metrics — counts of
events per year (records published, records rejected, first-appearance
newcomers). Nothing else may ever be projected: a median doesn't scale
with elapsed time, a share is already normalized to its year, and a
distinct-entity count (the active-CNA roster) is a headcount rather than
a flow. The math assumes the flow is uniform through the year and ignores
seasonality and late-year backfill; the site must render projections
visually distinct (dashed/hollow) and labeled.

Linux-kernel variants (optional `"without_linux"` key, added 2026-09-22):
exactly three files — `volume_curve.json`, `nine_eight_flood.json`,
`cna_concentration.json` — carry the same year series with the Linux kernel
CNA's records (assigner shortName exactly `"Linux"`) removed:
`{"cna": "Linux", "years": [...], "projection": {...}}`. `years` aligns
index for index with the parent `years`. Count series (volume, flood) are
exact subtractions — the contract fails any value above the parent's; the
concentration variant recomputes `top5_share`, `top10_share`, `hhi` and
`cna_count` over the remaining CNAs (newcomers are not recomputed). A
count variant carries its OWN optional `projection` (same rules as above,
paced from the reduced count); the site must never draw the parent's
projection over the reduced series. Only additive series get a variant: a
median cannot be taken apart by subtracting one CNA.

## site/data/meta.json

```json
{
  "generated_at": "2026-07-09T02:14:00Z",
  "sample": true,
  "sources": {
    "cvelist": {"release": "cve_2026-07-08_at_end_of_day", "cve_count": 251342},
    "epss": {"model_version": "v4", "score_date": "2026-07-08", "row_count": 248101},
    "kev": {"catalog_version": "2026.07.08", "count": 1402},
    "nvd": {"fetched_at": "2026-07-09T01:50:00Z"},
    "hibp": {"fetched_at": "2026-07-09T02:05:00Z", "breach_count": 1015}
    "attack": {"fetched_at": "2026-07-09T01:52:00Z",
               "latest_version": "19.1", "version_count": 40}
    "apnic": {"fetched_at": "2026-07-09T02:05:00Z", "economy_count": 10,
              "spread_economy_count": 203}
  }
}
```

`sources.hibp` is optional in the validator so older meta files stay
valid, but the pipeline always emits it — the HIBP stage has no skip flag
and no carry-forward: if the fetch fails, the run fails.
`sources.attack` is optional for the same reason as `nvd`/`market`
(`--skip-attack` with no prior data omits it); when present it carries
`fetched_at` (ISO-8601 UTC), the newest enterprise release's
`latest_version`, and `version_count` ≥ 1 (releases in the index), plus
`"stale": true` on carry-forward runs.
`sources.apnic` (Hygiene Index module) is validated additively — optional
because older committed meta files predate the module, but the hygiene
stage itself always emits it: `economy_count` = fixed-set economies with a
fetched series, `spread_economy_count` = economies that survived the
spread's sample floor.
`sources.epss_history` (EPSS Report Card module) is optional for the same
reason as `attack` (`--skip-epss-report` with no prior data omits it);
when present it carries `fetched_at` (ISO-8601 UTC), `graded` (KEV entries
with a day-before score) and `pending_backfill` (pairs not yet looked up),
plus `"stale": true` on carry-forward runs.
`sources.rescores` (Silent Rescores module) is validated additively —
optional because older committed meta files predate the module, but the
stage always emits it: `events_total` = rows on the committed event log
after tonight's append, `state_release` = the corpus release recorded in
tonight's fingerprint state (the release-skew guard's reference point).
`sources.kev_changelog` (KEV Changelog module) is validated additively —
optional because older committed meta files predate the module, but the
stage itself always emits it (no skip flag; it rides on the KEV fetch):
`fetched_at` (ISO-8601 UTC), `events_total` (rows in the committed event
log, additions included) and `last_observed` (date of the newest catalog
observation; empty string only in the degenerate no-record-yet case).

`sources.roster` (CNA Roster History module) is validated additively —
optional because older committed meta files predate the module, but the
stage itself always emits it (no skip flag): `fetched_at` (ISO-8601 UTC),
`org_count` (organizations on tonight's roster, `>= 1`) and `events_total`
(rows on the committed churn log after tonight's append).

`sources.feodo` (Botnet Weather module) is validated additively — optional
because older committed meta files predate the module, but the stage itself
always emits it (no skip flag): `fetched_at` (ISO-8601 UTC), `listed`
(C2s on tonight's blocklist, `>= 0` — **zero is a valid reading**, the
tracker's documented post-takedown state) and `online` (`>= 0`,
`<= listed`).

## site/data/severity_inflation.json  (chart 1, hero)

```json
{
  "generated_at": "...",
  "series": {
    "v2": [{"year": 2005, "n": 4931, "median": 6.8, "p25": 4.3, "p75": 7.5}],
    "v3": [{"year": 2016, "n": 6447, "median": 7.5, "p25": 6.1, "p75": 8.8}],
    "v4": [{"year": 2024, "n": 3120, "median": 7.3, "p25": 5.9, "p75": 8.6}]
  },
  "blended": [{"year": 2005, "n": 4931, "median": 6.8, "pct_high_critical": 31.4}],
  "annotations": [
    {"year": 2015, "label": "CVSS v3.0 released"},
    {"year": 2023, "label": "CVSS v4.0 released"}
  ],
  "headline": {
    "latest_year": 2026,
    "pct_high_critical_latest": 59.1,
    "baseline_year": 2020,
    "pct_high_critical_baseline": 31.4
  }
}
```

Notes: a CVE's score = CNA-assigned base score from cvelistV5 (highest
version available per record; if a record has both v3.1 and v4, it appears
in each version series it has a score for, but exactly once in `blended`
using the newest version's score). `pct_high_critical` = share of scored
CVEs that year with base score ≥ 7.0. `blended` includes only scored CVEs;
`n` = scored CVEs that year.

Statistical filters (production runs; disabled for fixture corpora): every
plotted point requires ≥ 100 scored CVEs that year; per-version points
cannot predate the version's spec release (v3: 2015, v4: 2023 — CNAs
backfill scores onto old records); `blended` points additionally require
scores on ≥ 20% of that year's published CVEs. The headline never uses
the generation year (it is partial — six months of data would fake a
trend): `latest_year` is the last complete year that survived the
filters. The baseline is `latest_year - 10` when that year survived,
else the earliest surviving year — `baseline_year` is authoritative;
consumers must never derive either year themselves.

## site/data/nine_eight_flood.json  (chart 2)

```json
{
  "generated_at": "...",
  "years": [
    {"year": 2010, "critical": 312, "high": 1204, "medium": 2417, "low": 502, "unscored": 89}
  ],
  "projection": {"year": 2026, "total": 48210, "elapsed": 0.521},
  "record_era": {"year": 2018, "min_share": 0.1}
}
```

Buckets: critical ≥9.0, high 7.0–8.9, medium 4.0–6.9, low 0.0–3.9 (a base
score of exactly 0.0 is low),
`unscored` = published that year with no base score anywhere in the record.
`projection` (optional; see "Pace projections" above): the current year's
published total — the sum across all five buckets, `unscored` included,
rejected records never counted — paced to a full year (`total` ≥ 1).
There is deliberately no per-bucket projection: bucket *shares* shift
within a year, and pacing each bucket separately would present the
current mix as a full-year claim.

`record_era` (optional): the first charted year in which at least
`min_share` (fixed at `RECORD_ERA_MIN_SHARE` = 0.10) of that year's
published records carry a base score in the record itself. The site draws
a vertical marker here: to its left, severity mostly lived downstream in
NVD's database (which this chart deliberately does not ingest), so the
near-empty severity bands are a record-format fact, not an ecosystem one.
Absent when no charted year clears the threshold (tiny fixture corpora);
`year` must be one of the charted years, `min_share` a float in (0, 1).

## site/data/score_vs_reality.json  (chart 3)

```json
{
  "generated_at": "...",
  "grid": [
    {"cvss_bucket": "9.0-10.0", "epss_bucket": "<0.1%", "n": 18234}
  ],
  "cvss_buckets": ["0.0-3.9", "4.0-6.9", "7.0-8.9", "9.0-10.0"],
  "epss_buckets": ["<0.1%", "0.1-1%", "1-10%", "≥10%"],
  "headline": {"pct_critical_epss_below_1pct": 83.4, "n_critical_with_epss": 45210},
  "kev": {
    "total": 1402,
    "below_high": 118,
    "pct_below_high": 8.4,
    "cvss_distribution": [{"bucket": "9.0-10.0", "n": 512}]
  }
}
```

`grid` covers scored CVEs that have a current EPSS score; every
(cvss_bucket, epss_bucket) cell present, `n` ≥ 0. Both bucket scales are
lower-edge inclusive and the labels say so: a base score of exactly 0.0
sits in `0.0-3.9` and an EPSS of exactly 0.10 sits in `≥10%` (the labels
read `0.1-3.9` / `>10%` until 2026-09-20; the same cells under corrected
names). `kev.cvss_distribution` and `time_to_poc.json` use the same CVSS
labels. Records without a score are never in a bucket.

## site/data/nvd_decay.json  (chart 4)

```json
{
  "generated_at": "...",
  "current": {
    "statuses": [{"status": "Awaiting Analysis", "n": 30412}],
    "backlog_total": 31102
  },
  "history": [
    {"date": "2026-07-09", "backlog_total": 31102, "awaiting_analysis": 30412}
  ]
}
```

`backlog_total` = Received + Awaiting Analysis + Undergoing Analysis.
History is read from `site/data/history/nvd_backlog.csv` (append-only,
columns: `date,backlog_total,awaiting_analysis,undergoing_analysis,received`),
one row per pipeline run date (last run per date wins).

## site/data/nvd_throughput.json  (chart 5)

```json
{
  "generated_at": "...",
  "min_known_duration": 30,
  "queue": {"median_days": null, "n_known_duration": 12},
  "history": [
    {"date": "2026-07-11", "received_new": 141, "entered_awaiting": 118,
     "analyzed_from_awaiting": 96, "deferred_from_awaiting": 4,
     "resweep": false}
  ]
}
```

Daily NVD status-transition counts, derived by diffing CyberMon's own
nightly per-CVE status snapshots (`pipeline/nvd_throughput.py`) — NVD
publishes totals only, never flow. **Every figure is observed-by-CyberMon,
not an official NVD number**: a "transition" is a status difference
between two of our snapshots (multiple hops between snapshots read as
one), and a queue wait is the span between our first sighting of the
CVE in the queue and our sighting of the exit — lower-bounded by the
nightly cadence. "Awaiting Analysis" and "Undergoing Analysis" are one
queue episode: a hop between them carries the since-date forward (the
clock keeps running), so a wait covers the CVE's whole visible stay in
the queue rather than its last status segment; any other transition
(a fresh entry, Received→Awaiting, Deferred→Awaiting) restarts the
clock. Since-dates are never invented: statuses recorded before the
tracker shipped have no entry date, so their transitions count in the
flow but never contribute a duration, and a queue hop whose episode
start was never observed is stamped at the hop.

`queue.median_days`/`n_known_duration` are cumulative over the whole
record; the median is null until `min_known_duration` timed exits have
accumulated (a median of a handful of observations is noise), and the
validator rejects a median published below the threshold. `history`
dates are unique and ascending; `resweep: true` flags runs whose sync did
a full feed resweep — drift healing can land catch-up transitions in one
lump on those dates. An empty `history` is legal (the record starts at
first deploy).

History is read from `site/data/history/nvd_throughput.csv` (append-only,
columns: `date,received_new,entered_awaiting,analyzed_from_awaiting,`
`deferred_from_awaiting,median_queue_days,n_known_duration,resweep`), one
row per pipeline run date. Unlike `nvd_backlog.csv`, a throughput row is a
DIFF between two states, so two successful runs on one date **sum** their
four flow counts (the second run diffs against the state the first already
advanced and sees only the flow since); `median_queue_days`, `n_known_duration`
and `resweep` come from the newer run (`median_queue_days` empty until the
threshold). Before 2026-09-07 the rule was last-run-wins, which erased
2026-08-30's flow after a manual re-dispatch; that row was repaired from git
history (617+2 / 584 / 336 / 256). Like `nvd_backlog.csv`, this CSV is the
IRREPLACEABLE original record — no upstream source can regenerate it.

Since 2026-09-08 each published `history[]` row also carries
`after_resweep` (bool, derived at build time: true on the row that FOLLOWS a
`resweep` row). The feed snapshot a resweep reads is up to ~25 h stale
(`FEED_STALENESS`), so the resweep day itself shows near-zero flow and the
catch-up lump lands the day after — `after_resweep` marks where the lump
is. The CSV is unchanged (no new column); the contract re-derives the flag
when present and tolerates its absence on older editions.

Since 2026-09-23 `analyzed_from_awaiting` counts every exit from the live
queue to Analyzed — Received included, symmetric with
`deferred_from_awaiting` (the column name is kept; the CSV shape does not
change). Only exits that were seen Awaiting/Undergoing are timed into the
median. Rows before that date counted Analyzed exits from Awaiting /
Undergoing only and are not rewritten.

Since 2026-11-05 the file may carry a `queue_survival` block (the NVD
queue waits section, chart 6); editions built before it, and their
`--skip-nvd` carry-forwards, lack it:

```json
"queue_survival": {
  "log_start": "2026-11-05", "log_days": 40,
  "min_exits": 30, "min_log_days": 28, "min_at_risk": 30,
  "ready": true,
  "exits": {"analyzed": 9100, "deferred": 4200, "other": 120},
  "censored": {"waiting": 6800, "requeued": 40},
  "horizon_days": 150, "median_days": 6,
  "checkpoints": [{"day": 7, "pct_waiting": 46.2, "at_risk": 5210}],
  "curve": [{"day": 1, "pct_waiting": 88.1, "at_risk": 9900, "exits": 1180}]
}
```

A Kaplan–Meier estimate with delayed entry, built from an exit log the
throughput tracker keeps on the NVD sync state (`queue_log_start`,
`queue_exits`; see `pipeline/nvd_throughput.py`). Subjects are queue stays
(Awaiting/Undergoing Analysis, since-date observed). An exit is the first
snapshot showing any status outside the live queue (`exits.analyzed` /
`deferred` / `other`); a return to Received ends the stay as censored
(`censored.requeued`); stays still open tonight are censored at their
current wait (`censored.waiting`). A stay already open when the log
started enters at its age on `log_start`. `curve` lists the days with at
least one exit up to `horizon_days`, plus one point at the horizon when
no exit fell on it; days strictly ascend, `pct_waiting` (0–100) never
rises, and every point has `at_risk` ≥ `min_at_risk` (the curve stops at
the first day below it). `checkpoints` are the curve's values at 7, 30
and 90 days, when the horizon reaches them; `median_days` is the first
curve day at or below 50%, null when the curve stays above. `ready` is
true only with a non-empty curve, `min_exits` logged exits and a log at
least `min_log_days` old; the validator rejects an early `ready`. An empty
or young record is legal (`log_start` null with `log_days` 0, or an empty
curve with `horizon_days` 0). If the NVD state is lost, the log restarts.

`meta.sources.nvd` may additively carry `throughput_events` (int ≥ 0):
the transitions counted by that run's diff; absent on carry-forward runs
and on runs with no previous state to diff against. `--skip-nvd` carries
`nvd_throughput.json` forward stale exactly like `nvd_decay.json` and
appends no CSV row.

**Record seam, 2026-07-16/17 (dated note — do not remove):** the per-CVE
status state was reseeded with `tools/seed_nvd_state.py` on 2026-07-16;
three same-day runs overwrote each other under the last-run-wins rule and
an older actions/cache state was briefly restored on 2026-07-17. Both
days carry `resweep=1`. Effects a reader will see in the CSV: the
07-15→16 organic flow row was replaced, `n_known_duration` is not
monotonic across the seam (30 → 0 → 31 → 344), and a large share of the
early timed exits were clocked in the post-seam catch-up on 2026-07-18.
The rows are honest observations of what the state showed each night —
the seam is a fact about the instrument, recorded here so it is never
misread as data corruption.

## site/data/cna_leaderboard.json  (chart 6)

```json
{
  "generated_at": "...",
  "window_years": 3,
  "min_cves": 100,
  "cnas": [
    {"cna": "GitHub_M", "org": "GitHub, Inc.", "n": 1234,
     "avg_cvss": 7.9, "median_cvss": 8.1, "pct_geq_9": 22.4, "pct_geq_7": 61.0}
  ]
}
```

Sorted by `pct_geq_9` descending. Uses CNA-assigned scores only (that is the
point of the chart). `cna` = short name from the record's assigner, `org` =
full org name where resolvable, else same as `cna`.

## site/data/volume_curve.json  (chart 7)

```json
{
  "generated_at": "...",
  "years": [{"year": 1999, "published": 1579, "rejected": 12}],
  "projection": {"year": 2026, "published": 51230, "rejected": 812,
                 "elapsed": 0.521}
}
```

`rejected` = records with state REJECTED, counted by original publication
year. A REJECTED record with no `datePublished` was never published, so it
has no publication year and is **excluded entirely** — it is a withdrawn
*reservation* (an ID minted and never used), not a withdrawn record. Do not
let it fall back to the CVE-ID year: that vintage is when the ID was
reserved, often years before the rejection, and counting it made closed
years ratchet upward forever as MITRE cleared stale reservations. On the
2026-07-16 corpus that fallback accounted for 66% of CVE-2023-* and 89% of
CVE-2025-* rejections, and it broke the rejection-share claim on 2026-08-28.
The same rule governs the `rejection_leaderboard` in cna_concentration.json.
`projection` (optional; see "Pace projections" above): the current year's
published and rejected counts paced to a full year. Keyed off the
published flow — it ships only when the current year has ≥ 1 published
record (so `published` ≥ 1); `rejected` may legitimately pace to 0.

## site/data/advisory_quality.json  (chart 8)

```json
{
  "generated_at": "...",
  "min_n": 500,
  "years": [
    {"year": 2018, "n": 16555,
     "missing_cwe": 9012, "pct_missing_cwe": 54.4,
     "missing_cvss": 8123, "pct_missing_cvss": 49.1,
     "missing_affected": 12002, "pct_missing_affected": 72.5}
  ]
}
```

Per publication year of *published* records (REJECTED excluded), how many
are missing each machine-readable field, checked against the record itself
(CNA and ADP containers): `missing_cwe` = no `problemTypes` description
with a `cweId` anywhere in the record; `missing_cvss` = no CVSS base score
in any metrics container (the same definition as `nine_eight_flood`'s
`unscored`); `missing_affected` = no `affected[]` entry carrying either a
`versions[]` item with a concrete version string (placeholders such as
"n/a"/"unspecified" don't count) or a definite `defaultStatus`
("affected"/"unaffected" — "unknown" doesn't count). Each `missing_*` ≤
`n`; `pct_missing_* = 100 * missing / n`. Years with fewer than `min_n`
published records are omitted (production 500; fixture mode 1). The
current year appears when it clears `min_n` and is partial — the site
labels it. Pre-2018 caveat: CWE and CVSS then lived downstream in NVD's
database, which this chart deliberately does not ingest — the early years
chart where the data lived, not sloppiness by today's CNAs.

## site/data/cwe_distribution.json  (chart 9)

```json
{
  "generated_at": "...",
  "min_n": 500,
  "window": {"start_year": 2016, "end_year": 2025},
  "top_cwes": [{"id": "CWE-79", "name": "Cross-site scripting"}],
  "years": [
    {"year": 2016, "n_tagged": 4102, "n_published": 6447, "pct_tagged": 63.6,
     "shares": {"CWE-79": 21.4, "other": 43.0}}
  ]
}
```

Each CWE-tagged published record contributes its **first-listed** cweId
(CNA container preferred, ADP fallback) — one class per record, so a
year's shares sum to ~100 (independent 1-decimal rounding). `window` =
the last 10 *complete* calendar years ending at `generated_at`'s year − 1;
the partial current year is excluded entirely (it cannot rank a decade).
`top_cwes` = up to 8 ids ranked by total tagged volume across the window,
ties broken by CWE number ascending; `name` comes from a small built-in
map (`pipeline/quality_metrics.py`), falling back to the bare id.
`years[].shares` carries **exactly** the `top_cwes` ids plus `"other"`
(everything not in the top 8), each a share of that year's `n_tagged`.
Shares describe the tagged subset only — `n_tagged`, `n_published` and
`pct_tagged` ship per year so consumers can state the coverage. Years
with fewer than `min_n` tagged records are omitted (production 500;
fixture mode 1).

## site/data/cvss_v4.json  (CVE Ecosystem, chart 10 — CVSS 4.0 adoption)

```json
{
  "generated_at": "...",
  "since_month": "2023-11", "container": "cna",
  "classes": ["v4_only", "both", "v3_only", "neither"],
  "months": [{"month": "2023-11", "published": 2443, "v4_only": 1,
              "both": 6, "v3_only": 1762, "neither": 674}],
  "years": [{"year": 2023, "published": 28847, "v4_only": 3, "both": 48,
             "v3_only": 17274, "neither": 11522, "neither_adp": 5829,
             "v4_cnas": 6}],
  "adopters": {"window_from": "2023-11", "min_v4": 50,
               "window_published": 161901, "window_v4": 37517,
               "adopter_count": 300, "top_share_pct": 80.6,
               "cnas": [{"cna": "VulDB", "published": 14165, "v4": 12778,
                         "v4_only": 2, "v4_share_pct": 90.2,
                         "v4_only_share_pct": 0.0}]},
  "compare": {"n": 23584, "median_delta": -0.1, "same_band": 16298,
              "v4_higher": 3410, "v4_lower": 3876, "same_band_pct": 69.1,
              "v4_higher_pct": 14.5, "v4_lower_pct": 16.4,
              "bins": [{"center": -3.0, "lo": -10.0, "hi": -2.8, "n": 149}],
              "min_n": 100,
              "cnas": [{"cna": "VulDB", "n": 12798, "median_delta": -0.4,
                        "same_band_pct": 60.5, "v4_higher_pct": 14.9,
                        "v4_lower_pct": 24.6}]},
  "headline": {"current_year": 2026, "current_month": "2026-09",
               "v4_share_current_pct": 31.3, "v4_current": 21509,
               "published_current": 68708, "latest_year": 2025,
               "v4_share_latest_pct": 25.8, "v4_cnas_current": 251}
}
```

Published records only, **CNA container only**: every record falls in
exactly one class — `v4_only` (CNA v4.0 score, no v3.x), `both`,
`v3_only` (3.0 and 3.1 alike), `neither` (no CNA v3.x/v4.0 score; a
v2-only record lands here); the contract fails a row whose classes don't
sum to `published`. ADP scores (CISA-ADP adds v3.1) are deliberately not
coverage here — the 9.8 flood's effective-score rule counts them because it
asks what severity a record carries, not who scored it; `neither_adp`
(per year) counts the "neither" records an ADP did score. `months` are
publication months from `since_month`, gap-filled, empty on a corpus with
no records since then; `years` run from 2023. `adopters` covers records
published since `window_from`, CNAs with ≥ `min_v4` v4.0-scored records
(production 50, fixture 1), top 15 by v4 volume; `top_share_pct` is those
15's share of all v4.0-scored records in the window. `compare` takes every
record whose CNA gave both a v4.0 and a v3.x base score (highest 3.x minor
version): `median_delta` is v4.0 − v3.x; band agreement uses the site's
severity bands; `bins` are half-point bins centred −3.0 … +3.0 (a bin
covers centre ± 0.2), the end bins open to ±10.0, summing to `n`; `cnas`
lists dual scorers with ≥ `min_n` records (production 100), top 8.
`headline` shares are v4.0-scored (v4_only + both) over published.

## site/data/cve_tags.json  (Record Tags module, all 3 charts)

```json
{
  "generated_at": "...",
  "schema_tags": ["unsupported-when-assigned", "disputed",
                  "exclusively-hosted-service"],
  "years": [{"year": 2004, "published": 1612,
             "counts": {"unsupported-when-assigned": 0, "disputed": 1,
                        "exclusively-hosted-service": 0}}],
  "window": {"from": 2022, "to": 2026, "years": 5},
  "boards": {"unsupported-when-assigned": {
      "total": 1146, "cna_count": 49, "active_cnas": 471,
      "top1_share_pct": 38.7, "top3_share_pct": 68.5, "min_n": 5,
      "cnas": [{"cna": "VulDB", "n": 444, "share_pct": 38.7,
                "cna_published": 16685, "rate_pct": 2.7}]},
    "disputed": {"...": "same shape"}},
  "severity": {"all": {"critical": 19872, "high": 71154, "medium": 86805,
                       "low": 8026, "unscored": 24775},
               "unsupported-when-assigned": {
                 "tagged": {"critical": 199, "...": "..."},
                 "same_cnas_untagged": {"critical": 9735, "...": "..."}},
               "disputed": {"...": "same shape"}},
  "context": {"private_tags": [{"tag": "x_open-source", "n": 2442}],
              "private_tag_count": 41,
              "adp_tags": [{"tag": "x_bundling-flagged-by-CVE-Program", "n": 39}],
              "schema_totals": {"unsupported-when-assigned": 1237,
                                "disputed": 1499,
                                "exclusively-hosted-service": 397}},
  "headline": {"latest_year": 2025, "unsupported_first_year": 2020,
               "unsupported_first": 21, "unsupported_latest": 423,
               "unsupported_latest_share_pct": 0.9, "current_year": 2026,
               "unsupported_current": 373, "disputed_from": 2020,
               "disputed_to": 2025, "disputed_min": 85, "disputed_max": 137,
               "disputed_share_pct": 0.4}
}
```

Published records only, `containers.cna.tags`, each distinct tag counted
once per record, by publication year. `years` runs gap-filled from the
first year any schema tag appears to the newest publication year (empty
when the corpus carries none — the page shows its no-data card); the site
computes shares from `counts` / `published` so sub-1% shares keep their
precision. `x_`-prefixed tags are CNA-private: tallied only in `context`
(top 6), never charted; `adp_tags` tallies ADP containers' tags (top 6).
`window` = the last `years` publication years ending at the newest one,
partial current year included. `boards` (`unsupported-when-assigned`,
`disputed`): `total` tagged records in the window, `cna_count` CNAs that
set the tag at all, `active_cnas` every CNA with a published record in the
window, `cnas` = up to 12 CNAs with ≥ `min_n` tagged records (production 5,
fixture 1) sorted by `n` desc, `rate_pct` = tagged over the CNA's own
published records in the window. `severity` buckets by the flood's
effective-score rule (newest version, CNA first then ADP): `all` = every
published record in the window, `tagged` (its total must equal the board's
`total`), `same_cnas_untagged` = every record of the CNAs that set the tag
in the window minus the tagged ones. `headline`: growth from the tag's first
year to the latest COMPLETE year (the partial current year quoted
separately as `unsupported_current`); the disputed range is over the last
six complete years. The record carries no tag date — nothing here is by
tagging time.

## site/data/kev_ransomware.json  (KEV Latency module, chart 4)

```json
{
  "generated_at": "...",
  "min_n": 10,
  "years": [
    {"year": 2021, "total": 311, "known": 62, "pct_known": 19.9}
  ],
  "catalog": {"total": 1402, "known": 289, "pct_known": 20.6}
}
```

Per calendar year of KEV `dateAdded`: entries added (`total`), entries
whose `knownRansomwareCampaignUse` is "Known" (case-insensitive; a missing
or "Unknown" field never counts), and `pct_known = 100 * known / total`.
Unlike `kev_latency`, ALL cohorts belong here, the 2021–22 seeding era
included: the catalog is read as a current snapshot, so every entry
carries CISA's present assessment regardless of when it was listed — a
back-catalog import is as real a data point as a fresh listing (same
reasoning as the remediation spans). No CVE-corpus join is involved.
Entries with an unparseable `dateAdded` join no year but still count in
`catalog` (whole-catalog totals, unfiltered). Years with fewer than
`min_n` entries are omitted (production 10; fixture mode 1). `known` ≤
`total` everywhere. Validator: `pipeline/tier2_contracts.py` (registered
into `pipeline/contracts.py`'s dispatch, as are the two charts above).

## site/data/market_hype.json  (Security Market module, all 3 charts)

```json
{
  "generated_at": "...",
  "window_months": 60,
  "sources": ["gdelt", "hn", "arxiv", "wiki", "edgar"],
  "backfill_remaining": 812,
  "terms": [
    {
      "id": "zero_trust",
      "label": "Zero Trust",
      "series": {
        "gdelt": [{"month": "2023-04", "n": 812, "index": 12.4}],
        "hn":    [{"month": "2023-06", "n": 41,  "index": 8.0}],
        "arxiv": [{"month": "2023-05", "n": 4,   "index": 40.0}],
        "wiki":  [{"month": "2023-05", "n": 14203, "index": 55.1}],
        "edgar": [{"month": "2023-05", "n": 31,  "index": 62.0}]
      },
      "yoy": {
        "gdelt": {"latest_month": "2026-06", "pct_change": 340.2,
                  "n_latest_12m": 41200, "n_prior_12m": 9360},
        "hn": null,
        "arxiv": {"latest_month": "2026-06", "pct_change": 118.6,
                  "n_latest_12m": 61, "n_prior_12m": 28},
        "wiki": {"latest_month": "2026-06", "pct_change": 12.3,
                 "n_latest_12m": 160410, "n_prior_12m": 142840},
        "edgar": null
      },
      "divergence": {
        "gdelt_index_avg3m": 88.1, "arxiv_index_avg3m": 61.4,
        "research_vs_media_index": -26.7, "direction": "media_leads"
      }
    }
  ],
  "headline": {
    "top_riser":  {"term_id": "agentic_ai", "label": "Agentic AI",
                   "source": "gdelt", "pct_change": 340.2},
    "top_faller": {"term_id": "sase", "label": "SASE",
                   "source": "hn", "pct_change": -41.8},
    "top_divergence": {"term_id": "post_quantum",
                       "label": "Post-Quantum Cryptography",
                       "research_vs_media_index": 55.6,
                       "direction": "research_leads"}
  }
}
```

Notes: `window_months` = rolling window ending at the current calendar
month. Each `series[source]` is sorted ascending by `month` (`YYYY-MM`),
unique months, and may be SPARSE — months not yet fetched (HN backfill in
progress) or outside a source's coverage are omitted, never zero-filled.
`backfill_remaining` = pending (term, month) HN fetches. `n` = raw count
from that source's API; `index` = `round(100 * n / max(n over the emitted
series), 1)` (all `0.0` when the peak is 0) — index-to-own-peak, NOT
share-of-total, so editing the tracked-term list never reshapes other
terms' history.

The two v1.1 sources: `wiki` = monthly pageviews (`agent=user`, bot
traffic excluded) of ONE curated en.wikipedia article per term — the
term→article mapping is reviewable data in `pipeline/market_terms.py`,
and a term mapped to `null` (no on-topic article exists; CNAPP at
launch) simply has an empty `wiki` series. Months before an article
existed are gaps, not zeros. `edgar` = SEC EDGAR full-text-search
filing counts (`hits.total.value`) for the term as a quoted phrase, one
request per (term, month), acronyms spelled out to dodge finance
collisions (XDR = SDR currency, MDR = EU medical-device regulation).
Both lanes re-fetch their whole window nightly (stateless, like
GDELT/arXiv); a failed fetch keeps the previously cached months.
Transitional: a published file may still declare the pre-v1.1
`"sources": ["gdelt", "hn", "arxiv"]` (with exactly those per-term
keys) until the first five-source nightly rewrites it — the validator
accepts precisely those two shapes, never a mix.

`yoy[source]` is `null` unless the pair has EVERY one of the 24 calendar
months ending at `latest_month` populated (since 2026-09-20 the windows
are fixed calendar spans anchored at the latest complete month — the
month before the generation month — for every term and source; a gap
inside the span withholds the figure rather than sliding the window back
over it, which until then could compare mismatched periods under one
label), a nonzero prior-12-month sum, AND at least 30 raw hits across the
two compared windows (`MIN_YOY_VOLUME` — a percentage of almost nothing
is a rumor, not a rate); `pct_change` is computed on raw counts and
`latest_month` is the anchor. `divergence` is `null` unless both `gdelt`
and `arxiv` have all three months ending at that same anchor AND ≥ 10 raw
hits across those three months (`MIN_DIVERGENCE_VOLUME` — two papers
against a two-paper peak is an index of 100 and a fabricated headline,
not a divergence; before 2026-09-20 each source's own three most recent
months were averaged, which could compare different periods);
`research_vs_media_index` = arxiv 3-month index average minus gdelt's —
divergence deliberately stays gdelt-vs-arxiv after v1.1: those two
remain the cleanest media-vs-research pair (Wikipedia mixes both
audiences, EDGAR tracks investor language); `direction` ∈
research_leads / media_leads / aligned with a ±10 dead zone. arXiv series store an explicit count for every window month on a
successful fetch, zeros included — for arXiv the gaps ARE the world;
only failed fetches leave gaps. Every `headline` field is nullable — no eligible pair means
`null`, never a fabricated number; ties break by `term_id` ascending.

The term list (ids, labels, per-source query strings) lives in
`pipeline/market_terms.py`. Validator: `pipeline/market_contracts.py`
(registered into `pipeline/contracts.py`'s dispatch).


### Lane freshness (added 2026-09-08)

The sync state records `last_success` per source lane; a lane with no
successful pass for more than 3 days (`market_metrics.STALE_AFTER_DAYS`)
is listed in the new top-level `stale_sources` (array of source ids, a
subset of `sources` in that order, no duplicates; every fresh build emits
it, possibly empty — optional only on files written before the key
existed and their `--skip-market` carry-forwards). Invariants: for every
term `yoy[source]` is null when `source` is stale; `divergence` is null
when `gdelt` or `arxiv` is stale; `headline.top_riser` / `top_faller`
never name a stale source. Series are still published for stale lanes.
A lane whose last success predates the first day of the generation month
also publishes no cell for the previous month (it was only partially
fetched) on top of the existing current-month trim, so a closed month is
never published from a partial fetch. Since 2026-09-22 the same rule also
applies per term: the sync state carries `term_success`
(`{source: {term_id: ISO}}`, stamped when that term's own fetch landed —
a refreshed curve for GDELT/arXiv/Wikipedia, the closing-month cell for
HN/EDGAR), and a term whose stamp predates the generation month (or is
missing for a cached series once the key exists) publishes no
previous-month cell for that source, so its YoY and divergence are
withheld that night even when the lane itself is fresh. Older states are
seeded from the lane stamps, so the upgrade marks nothing partial. The
output shape is unchanged. `meta.sources.market` carries the
same `stale_sources` list. arXiv: an empty first page is re-requested
once, and an empty result for a term with a nonzero cached series is
treated as a failed fetch (cache kept), never as an all-zero observation.
EDGAR: a capped `hits.total` (`relation` ≠ `eq`) is rejected. The HN lane
aborts after 5 consecutive failed cells.

## site/data/kev_latency.json  (KEV Latency module, all 3 charts)

```json
{
  "generated_at": "...",
  "matched": {"total_kev": 1635, "matched_cve": 1601, "unmatched_cve": 34},
  "launch_backfill": {"date_added_before": "2023-01-01", "n": 866,
                      "median_days": 1808.0},
  "latency_by_year": [
    {"year": 2022, "n": 214, "median_days": 39.0, "p25_days": 6.0,
     "p75_days": 412.0, "pct_negative": 3.7, "pct_over_365d": 21.5}
  ],
  "latency_buckets": [
    {"bucket": "before_publish", "n": 39, "pct": 3.6},
    {"bucket": "0-7d", "n": 312, "pct": 28.9}
  ],
  "remediation_span_by_year": [
    {"year": 2021, "n": 291, "median_days": 180.0, "p25_days": 180.0,
     "p75_days": 180.0}
  ],
  "headline": {"latest_year": 2025, "median_days_latest": 27.0,
               "pct_over_365d_latest": 15.2,
               "baseline_year": 2022, "median_days_baseline": 39.0}
}
```

Notes: `latency_days = KEV dateAdded − CVE datePublished`, day precision;
negative values are KEPT (CISA sometimes lists a CVE before its record
publishes — that ordering is signal). Entries with `dateAdded` before
2023-01-01 are the catalog's seeding era — the November 2021 launch batch
plus the back-catalog import waves that ran through 2022 (empirically: the
median nominal "latency" of 2022 additions is 1,436 days vs 12 for 2023) —
whose nominal "latency" measures the age of the inherited backlog, not
triage speed; they are excluded from
`latency_by_year`/`latency_buckets`/`headline` and reported once as
`launch_backfill` (`median_days` null iff `n` = 0). KEV
ids with no `datePublished` join in the corpus are counted in
`matched.unmatched_cve` and excluded from all stats. Years plot only with
≥ 10 matched entries (fixture mode: 1). `remediation_span_by_year` =
`dueDate − dateAdded` by dateAdded year, INCLUDING the launch cohort (a
deadline is policy, real regardless of CVE age). Buckets are fixed, in
order: before_publish, 0-7d, 8-30d, 31-90d, 91-365d, 1-3y, 3-5y, 5-10y,
10y+ (lower edge inclusive, years of 365 days: 1-3y = 366–1095 days, 3-5y =
1096–1825, 5-10y = 1826–3650, 10y+ ≥ 3651). Until 2026-11-05 the last three
were one `3y+` bucket.

Since 2026-11-05 (the KEV vintage section) two more keys:

```json
"vintage_by_year": [
  {"year": 2025, "n": 245, "over_1y": 56, "pct_over_1y": 22.9,
   "buckets": [{"bucket": "1-3y", "n": 17, "pct": 6.9},
               {"bucket": "3-5y", "n": 15, "pct": 6.1},
               {"bucket": "5-10y", "n": 17, "pct": 6.9},
               {"bucket": "10y+", "n": 7, "pct": 2.9}]}
],
"oldest_recent": {
  "window_days": 365, "since": "2025-11-06", "until": "2026-11-05",
  "n_listed": 313, "n_over_10y": 15,
  "entries": [{"cve_id": "CVE-2008-4128", "date_added": "2026-07-13",
               "date_published": "2008-09-18", "age_days": 6507}]
}
```

`vintage_by_year` has exactly the `latency_by_year` years (same entries,
same min_n); `n` and `pct_over_1y` equal that row's `n` and
`pct_over_365d` (the validator checks both), and the four bucket counts
(always these four, in this order) sum to `over_1y`. `oldest_recent`
covers matched entries whose `dateAdded` lies in the `window_days` days
ending on the edition date, both ends included, any cohort; `entries`
lists at most ten, oldest first (ties by CVE id), with `age_days` =
`dateAdded − datePublished` (re-derived by the validator). `n_over_10y`
counts window entries older than 3,650 days. `headline.latest_year` is the last complete year that
survived filters; `baseline_year` = latest − 3 when present, else the
earliest surviving year — payload-authoritative, never derived.

## site/data/dnssec_adoption.json  (Hygiene Index module, all 3 charts)

```json
{
  "generated_at": "...",
  "window": "30_day",
  "world": {
    "cc": "XA",
    "series": [{"month": "2013-10", "validating_pc": 8.6}],
    "latest": {"date": "2026-07-07", "validating_pc": 38.5,
               "partial_pc": 8.8, "seen": 493075676},
    "baseline": {"month": "2016-07", "validating_pc": 14.6}
  },
  "economies": [
    {"cc": "PH", "name": "Philippines", "latest_pc": 93.5,
     "series": [{"month": "2014-03", "validating_pc": 41.2}]}
  ],
  "spread": {
    "min_seen": 10000,
    "n_economies": 203,
    "buckets": [{"bucket": "<10%", "n": 13}]
  }
}
```

Source: APNIC Labs' measured DNSSEC validation
(`stats.labs.apnic.net/cgi-bin/json-table.pl?x=<code>` for time series;
the `/dnssec` world-map page's inline table for the snapshot). Everything
reads APNIC's **30-day smoothed window** (`window` is pinned to
`"30_day"`); `validating_pc` = share of sampled users behind validating
resolvers, `partial_pc` = APNIC's "partially validating" share (mixed
resolver sets). Upstream publishes its full daily history, so the stage
is stateless — refetched in full nightly, no committed history file.

`world.series` = one point per calendar month (the month's last published
day), sorted ascending, unique, non-empty; `world.latest` is the exact
newest day and must fall inside the newest series month.
`world.baseline` is payload-authoritative (consumers never derive it):
the point 120 months before the newest month, else the series' first
month — its `month` must be one of the charted months.

`economies` = the FIXED ten-economy set (`pipeline/fetch_dnssec.py
ECONOMIES` — the ten largest by APNIC's weighted sample count, i.e. its
internet-user estimate, frozen at module creation 2026-07-10: CN IN US BR
ID JP MX RU PH NG), each with quarter-end-month sampling (Mar/Jun/Sep/Dec
last published day, plus the newest available month). Sorted by
`latest_pc` descending; at most 10 entries; unique codes. Fixture runs
may carry a subset (only the series with fixture files).

`spread` = one-economy-one-vote distribution from the world-map snapshot:
economies with `seen >= min_seen` (production 10,000) in the current
30-day window, bucketed by `validating_pc` into exactly
`["<10%", "10-25%", "25-50%", "50-75%", "75%+"]` (that order; lower edges
inclusive); bucket counts must sum to `n_economies`. APNIC's region
pseudo-codes (XA–XW, QM–QS) are excluded — QA (Qatar) is a real economy
and stays. Measurement caveat (stated in the site methodology): APNIC
measures via ad-delivered test fetches, so rates are sampled estimates
weighted to each economy's estimated internet population.
Validator: `pipeline/hygiene_contracts.py` (registered into
`pipeline/contracts.py`'s dispatch).

## site/data/cna_concentration.json  (CNA Concentration module, all 3 charts)

```json
{
  "generated_at": "...",
  "years": [
    {"year": 2025, "cna_count": 341, "newcomer_count": 47,
     "top5_share": 34.9, "top10_share": 48.2, "hhi": 782.1}
  ],
  "rejection_leaderboard": {
    "window_years": 5, "min_total": 50,
    "cnas": [{"cna": "mitre", "total": 4820, "rejected": 1104,
              "rejected_rate_pct": 22.9}]
  },
  "headline": {"latest_year": 2025, "cna_count_latest": 341,
               "top5_share_latest": 34.9, "hhi_latest": 782.1,
               "baseline_year": 2015, "top5_share_baseline": 71.8,
               "hhi_baseline": 2510.3},
  "projection": {"year": 2026, "newcomers": 52, "elapsed": 0.521}
}
```

Notes: `years` = the corpus's full publication span, gap-filled, NO
minimum-volume filter (a single-CNA 1999 with `hhi` 10000.0 is history,
not noise). `cna_count` = distinct CNAs with ≥ 1 published or rejected
record that year; `newcomer_count` = CNAs whose first-ever activity is
that year. `top5_share`/`top10_share` = the year's top-N CNAs by
published count as a share of the year's published total. `hhi` is the
standard Herfindahl-Hirschman index on its conventional **0–10000**
scale — a documented exception to the 0–100 percentage rule; site copy
must cite it on its own terms (top-N share and HHI can disagree).
`rejection_leaderboard`: window = last `window_years` calendar years
ending at the newest published year; `total = published + rejected`
in-window, CNAs under `min_total` excluded; `rejected_rate_pct` =
`100 * rejected / total` (bounded on purpose — the backlog's literal
"rejected/published" is unbounded and is not shipped). Deliberately NOT
shipped: any "reserved-but-never-published" rate — reserved-only IDs
produce no record in the cvelistV5 release, so that stat would be
survivorship-biased; it needs a different data source.
`projection` (optional; see "Pace projections" above): the current year's
`newcomer_count` paced to a full year (`newcomers` ≥ 1). First
appearances are events — a flow — so a pace applies, on the strong
assumption that newcomers arrive uniformly through the year. `cna_count`
is a roster headcount and is never projected; nor are the shares or the
HHI. Validator: `pipeline/tier1_contracts.py`.

## site/data/cve_calendar.json  (CVE Calendar module, all 3 charts)

```json
{
  "generated_at": "...",
  "min_n": 500,
  "id_age": {
    "years": [
      {"year": 2025, "n": 48168, "same_year": 38337, "one_year": 5495,
       "two_plus": 4336, "pct_same_year": 79.6, "pct_one_year": 11.4,
       "pct_two_plus": 9.0, "pct_prior_year": 20.4}
    ],
    "clamped_negative": 0,
    "headline": {"latest_year": 2025, "pct_prior_year_latest": 20.4,
                 "baseline_year": 2015, "pct_prior_year_baseline": 14.3}
  },
  "weekday": {
    "years": [
      {"year": 2025, "n": 48168,
       "counts": [7447, 11783, 9375, 8961, 7009, 2104, 1489],
       "pct": [15.5, 24.5, 19.5, 18.6, 14.6, 4.4, 3.1]}
    ],
    "comparison": {"latest_year": 2025, "baseline_year": 2015}
  },
  "patch_tuesday": {
    "calendar_pct": 3.3,
    "years": [
      {"year": 2025, "n": 48168, "on_pt": 4737, "pct": 9.8,
       "tuesday_baseline_pct": 5.7,
       "top_day": {"date": "2025-02-26", "n": 790}}
    ],
    "headline": {"latest_year": 2025, "pct_latest": 9.8,
                 "tuesday_baseline_latest": 5.7}
  }
}
```

Everything covers PUBLISHED records only, grouped by publication year, and
every date judgment is **UTC** (the date the record carries; a Tuesday
evening in California is a Wednesday UTC, so any timezone skew pushes
counts toward the *next* day — the direction is documented, never hidden).

`id_age`: how old the CVE ID's year prefix was at publication —
`same_year` / `one_year` / `two_plus` (the three always sum to `n`).
The ID year is reservation paperwork, not a discovery date; that is the
chart's point. An ID year *after* the publication year (late-December
reservations published under January's clock) clamps to `same_year` and
increments `clamped_negative` (whole-corpus count; 0 in the real corpus
today — the rule exists so a future occurrence is visible, not silent).
Records with no `datePublished` take their publication year from the ID
and are `same_year` by construction; records whose ID year doesn't parse
are skipped. `pct_prior_year` = `100 * (n - same_year) / n`, computed on
counts (never by summing rounded percentages). `headline` compares the
latest complete charted year against `latest_year - 10` when charted,
else the earliest charted year — payload-authoritative, consumers never
derive either year. `headline` is null iff no year is charted.

`weekday`: `counts`/`pct` are exactly 7 entries, **Monday-first**
(`datetime.weekday()` order), over records with a day-precision
`datePublished`; `counts` sums to `n`, so `n` here can sit below the
hero's (the undated join no day tally). `comparison` names the two years
the site contrasts (same latest/baseline rule as the hero headline; null
iff no year is charted).

`patch_tuesday`: `on_pt` counts records published on the month's second
Tuesday — defined precisely as the Tuesday whose day-of-month is 8–14,
UTC; there are exactly 12 such days every year. `calendar_pct` is pinned
to 3.3 (= 12/365 rounded to 1 decimal; 12/366 rounds to the same 3.3) —
the uniform-calendar baseline the site draws, so every chart states the
comparison it is making: these are days holding N× their calendar share.
That baseline alone over-credits the release train — Tuesday is the
busiest day of the CVE week regardless — so since 2026-09-20 each year
also carries `tuesday_baseline_pct` (optional on older editions; null when
the window holds no other Tuesday): the share those patch Tuesdays would
carry as ORDINARY Tuesdays — records on the year's other Tuesdays,
averaged per Tuesday over the year's observation window (first to last
dated record, Tuesdays counted from the actual dates), times the window's
patch-Tuesday count, as a share of `n`. `headline.tuesday_baseline_latest`
mirrors the latest year's value (validator-enforced). The gap between
`pct` and it is what the release train adds beyond the generic Tuesday
effect — a residual, not an isolated cause.
`top_day` (tooltip only, never copy) is the year's single busiest
publication day, ties broken by earliest date. This section charts
exactly the `weekday` years — both derive from one day tally. Years with
fewer than `min_n` records (per section, on that section's own
denominator) are omitted (production 500; fixture mode 1). The partial
current year charts when it clears `min_n` — the site labels it — but
never feeds a headline or comparison. No pace projection: every series
here is a share, already normalized to its year. Validator:
`pipeline/calendar_contracts.py` (registered into
`pipeline/contracts.py`'s dispatch).

## site/data/rescore_log.json  (Silent Rescores module, all 3 charts)

```json
{
  "generated_at": "...",
  "weeks": [
    {"week": "2026-W29", "rescore_up": 12, "rescore_down": 7,
     "first_score": 31, "version_shift": 4, "score_removed": 1}
  ],
  "magnitude": {
    "min_n": 30, "n": 84, "up": 51, "down": 33,
    "buckets": [{"bucket": "+0.1..+1.9", "n": 40}],
    "median_delta": 0.6
  },
  "cna_board": {
    "min_events": 3,
    "cnas": [{"cna": "VendorX", "rescores": 21, "up": 14, "down": 7}]
  },
  "catalog": {
    "state_size": 331204,
    "corpus_release": "cve_2026-07-11_0700Z",
    "totals": {"rescore": 84, "version_shift": 9,
               "first_score": 112, "score_removed": 3},
    "events_total": 208,
    "first_observed": "2026-07-12"
  }
}
```

Source: CyberMon's own nightly diffs of the cvelistV5 corpus. The CVE
record carries no changelog of its own; the upstream record of every edit
is the cvelistV5 git history, and what this module adds is a normalized
nightly diff of the *effective* CNA score, not unique possession of the
history. Each night, the streaming pass collects a per-published-CVE
**fingerprint** — the newest-version CNA-assigned base score as
`(exact CVSS version, score)`, the version being the label the metric key
names (`v2.0`, `v3.0`, `v3.1`, `v4.0`; the family still picks the newest
entry, v4 > v3 > v2),
extracted by the SAME property the severity-inflation chart's blended
series reads (`CveFacts.newest_cna_fingerprint`), so the two modules can
never disagree about a record's score — and diffs it against last night's
fingerprints (**`site/data/history/rescore_state.json`**, COMMITTED next
to the log like the KEV changelog's `kev_state.json`; it also records the
corpus release tag and the last observed date). The state used to live in
`.cache` behind actions/cache — which saves only on job success, so two
failed nights restored the same stale state and double-appended the same
events; committed state and log now travel in the same nightly commit.
Unscored published records are kept in the state
with a null fingerprint: that is what makes a late first score
distinguishable from a brand-new record.

Event taxonomy — the boundaries are the module's honesty rules:
`rescore` = same CVSS version, different score (the ONLY type with an
up/down direction and the only population the magnitude section reads);
`version_shift` = the record's newest scored CVSS version changed, the
exact version — a 3.0 → 3.1 re-issue is a version shift, never a rescore
delta — and score comparison across versions is NOT a rescore (different
scales), so shifts are logged separately and never charted as up/down,
even when the number moved; `first_score` = a record already on last night's log gained
its first in-record CNA score — backfill-scoring, counted separately,
never an edit; `score_removed` = the score disappeared from a
still-published record. Brand-new records and records leaving the
published corpus produce no event.

Events append to **`site/data/history/rescore_log.csv`** (columns:
`observed_date,cve,cna,change_type,version_old,score_old,version_new,
score_new`; empty cells = not applicable, scores at 1 decimal, dates
non-decreasing; `cna` is the assigner named on the record the night the
edit was observed). Like `nvd_backlog.csv`, this file is an **original
dataset accumulated by this project and is not regenerated** — the raw
edits could in principle be replayed from cvelistV5's git history, but
this normalized nightly diff exists nowhere else; the weekly
`data-backup-*` tags are its rollback insurance.

**Version-label migration (2026-09-20).** Rows and state written before
that date carry the version *family* only (`v3`, `v4`, `v2`); rows since
carry the exact label (`v3.1`). The committed rows are never rewritten.
On the first diff after the change, a stored family label against an
exact label of the same family counts as the same version
(`rescore_tracker.same_version`): an equal score emits nothing and the
state simply upgrades to the exact label; a changed score is a `rescore`
whose `version_old` is the family label as stored and `version_new` the
exact one (the only shape of rescore row whose two version cells differ —
they always share a family). A different family is a `version_shift` as
before. That one night cannot tell a genuine 3.0 → 3.1 re-issue from a
same-version edit; every night after it can. `rescore_log.json` is rebuilt from the full
CSV nightly; the CSV is written only after every output validates.

Self-healing and re-run safety: a missing/unreadable state rebuilds from
tonight's corpus and the night logs zero events (at worst one night's
diffs are lost; the committed CSV is untouched). When tonight's corpus
release equals the state's recorded release, the diff is skipped so
re-runs never double-count; state and CSV are persisted together, only
after a fully validated run, so a failed run's retry still diffs and the
two files cannot diverge. Belt-and-suspenders double-count guard: if the
state is nevertheless stale (its `last_observed` predates the log's
newest observed date), any diffed event identical (cve, change_type, old
fields, new fields) to one already on the log is dropped with a loud
warning — with committed state it should never fire; firing means
state/log divergence and a human should look.

`weeks` = per-ISO-week (`YYYY-Www`, UTC observation dates) event counts,
gap-filled between the first and last observed week, sorted, unique;
`rescore_up`/`rescore_down` split rescores by direction, the other three
types count whole (direction-free by design). Weekly counts must sum to
`catalog.totals` per type. `magnitude` covers rescore events only
(`n == catalog.totals.rescore`; `up + down == n`): signed deltas
`score_new − score_old` (same exact version by construction, the
migration night's family-labelled rows included) in the fixed
buckets `<=-4.0, -3.9..-2.0, -1.9..-0.1, +0.1..+1.9, +2.0..+3.9, >=+4.0`
(a delta of exactly 0 cannot occur). `buckets` and `median_delta` are
null exactly while `n < min_n` (production 30; fixture mode 1) — the site
renders the placeholder from `n`, never a fake distribution. `cna_board`
= CNAs with at least `min_events` rescore events (production 3; fixture
mode 1), `up + down == rescores` per row, sorted by `rescores`
descending. `catalog` is the audit block: totals carry exactly the four
change types and sum to `events_total`; `first_observed` is null exactly
when the log is empty — the record starts at first deploy, and the data
file says so rather than hiding it. No pace projection: the record is
launch-thin and edit flow is nightly-batched, so a pace would be noise
dressed as a forecast. Validator: `pipeline/rescore_contracts.py`
(registered into `pipeline/contracts.py`'s dispatch).

## site/data/breach_ledger.json  (Breach Ledger module, all 3 charts)

```json
{
  "generated_at": "...",
  "min_n": 10,
  "catalog": {
    "total": 1015, "cohort": 982,
    "excluded": {"fabricated": 3, "spam_list": 16, "malware": 8,
                 "stealer_log": 6}
  },
  "import_era": {"added_before": "2014-01-01", "n": 7, "median_days": 511.0},
  "lag_by_year": [
    {"year": 2014, "n": 27, "median_days": 5.0, "p25_days": 1.0,
     "p75_days": 222.0, "pct_negative": 0.0, "pct_over_365d": 25.9}
  ],
  "volume_by_year": [
    {"year": 2013, "breaches": 7, "records": 155137175}
  ],
  "class_shares": {
    "classes": ["Email addresses", "Passwords", "Names", "Usernames",
                "IP addresses", "Phone numbers"],
    "years": [
      {"year": 2016, "n": 109,
       "shares": {"Email addresses": 100.0, "Passwords": 74.3,
                  "Names": 45.0, "Usernames": 39.4,
                  "IP addresses": 33.9, "Phone numbers": 22.9}}
    ]
  },
  "headline": {"trend_n": 975, "median_days": 144.0, "pct_over_365d": 35.5,
               "latest_year": 2025, "median_days_latest": 194.0},
  "projection": {"year": 2026, "breaches": 149, "elapsed": 0.523}
}
```

Source: the Have I Been Pwned public breaches feed (one JSON GET, no key;
attribution carried in the site footer). Cohort rule, applied everywhere:
`IsFabricated` (never happened) and `IsSpamList` (address collections, no
breached organization) are excluded; `IsMalware` and `IsStealerLog` are
excluded for the same reason as spam lists — real credential theft, but
harvested device-by-device with no single breached organization, and a
nominal `BreachDate` that describes the compilation of the corpus, which
would poison the lag stats. Each excluded entry counts under its FIRST
matching reason, in that order, so `cohort + sum(excluded) == total`
always holds — `catalog` is the audit trail. `excluded` carries exactly
those four keys.

All per-year series group by the `AddedDate` calendar year (years ≥ 2013,
sorted, unique). Entries with an unparseable `AddedDate` join no year but
still count in `catalog`; lag stats additionally require a parseable
`BreachDate`.

`lag_by_year` (hero): `lag = AddedDate − BreachDate` in days, per catalog
year, median + p25/p75. Negative lags (a breach catalogued before its
stated breach date — HIBP's best estimate, sometimes only month-precise) are KEPT, never
floored — same rule as `kev_latency`, they flag source date quality.
Entries with `AddedDate` before `import_era.added_before` (fixed at
`2014-01-01`) are the catalog's opening import — HIBP launched 2013-12-04
by loading breaches that were already public (empirically: six of its
seven December 2013 entries predate the service itself, median nominal
lag 511 days, vs a 5-day median for 2014 additions) — and are excluded
from `lag_by_year` and `headline`, reported once as `import_era`
(`median_days` null iff `n` = 0). Pre-2014 *breaches* surfacing later
stay in the trend: surfacing late is the measured phenomenon; only the
opening import is an artifact of the catalog's birthday. Years with fewer
than `min_n` cohort breaches are omitted (production 10; fixture mode 1).

`volume_by_year`: cohort breaches catalogued per year (`breaches` ≥ 1 —
a year exists only because something was catalogued) and `records` = the
year's `PwnCount` sum (compromised accounts per breach; a person appears
once per breach they are in, so the sum counts exposures, not people).
No `min_n` filter and no import-era exclusion — counts are counts.

`class_shares`: `classes` = up to 6 data classes ranked by the number of
cohort breaches listing them, all-time, ties broken alphabetically —
derived from the data nightly, never hardcoded, so the list may reshape
as the catalog grows. `years[].shares` carries exactly those classes;
each value is the share of that year's cohort breaches listing the class
(counted at most once per breach). Multi-label: shares are independent
per class — there is deliberately no "other" key and no 100% sum. Years
under `min_n` are omitted.

`headline`: `trend_n`/`median_days`/`pct_over_365d` pool every trend-era
lag (import era excluded, all years, unfiltered by `min_n`);
`latest_year`/`median_days_latest` echo the last complete plotted year,
falling back to the partial current year only when nothing else survived
(`kev_latency` rule). An empty trend is `trend_n` 0, zeros elsewhere and
`latest_year` 0 — consumers must treat `latest_year` 0 as "no data",
never as a year.

`projection` (optional; see "Pace projections" above): the current year's
catalogued-breach count paced to a full year (`breaches` ≥ 1). Breaches
catalogued are a flow, so a pace applies; `records` is deliberately never
projected — one mega-dump can outweigh the rest of the year, so a records
pace would dress one upload up as a forecast. Validator:
`pipeline/breach_contracts.py` (registered into `pipeline/contracts.py`'s
dispatch).

## site/data/extortion_ledger.json  (Extortion Ledger module, all 3 charts)

```json
{
  "generated_at": "...",
  "min_n": 10,
  "revenue_by_quarter": [
    {"year": 2020, "quarter": 3, "usd": 139502184}
  ],
  "payments_by_year": [
    {"year": 2016, "payments": 9324, "usd": 68400000, "median_usd": 575.5}
  ],
  "families": {
    "top": [
      {"family": "Conti", "usd": 101561482, "payments": 128,
       "first_year": 2017, "last_year": 2022}
    ],
    "other": {"families": 96, "usd": 12345678, "payments": 990},
    "unattributed": {"usd": 682149269, "payments": 850}
  },
  "catalog": {"addresses": 11186, "families": 106, "transactions": 21802,
              "payments": 18902, "total_usd": 1018573922},
  "headline": {"total_usd": 1018573922,
               "peak_quarter": {"year": 2020, "quarter": 3, "usd": 139502184},
               "first_year": 2012, "last_year": 2024}
}
```

Source: the Ransomwhere export (`api.ransomwhe.re/export`, CC0) —
crowdsourced, verified ransomware payment addresses with their on-chain
transactions. Everything in this file is a FLOOR: a payment enters the
dataset only after someone reported the address and the transfers were
verified, so site copy must always claim "at least this much", never
"the market is this big".

All `usd` values are **integers (whole dollars)** at the HISTORICAL
BTC/USD rate of each transaction's date (upstream's `amountUSD`; the
implied rate per transaction year tracks the price history) — a 2016
payment stays in 2016 dollars. `median_usd` is the one float, rounded to
**2** decimals — a documented exception to the 1-decimal rule: early
mass-campaign years have sub-dollar medians ($0.03 in 2013), which
1-decimal rounding would crush to a false zero. Years are bounded below
by 2008 (pre-Bitcoin "payments" are parser breakage); any single USD
value above 10^10 fails validation as a unit error (satoshi summed as
dollars).

`revenue_by_quarter`: transaction `amountUSD` summed by the UTC calendar
quarter of the on-chain timestamp, over ALL ledger entries as published
(the export lists a transaction once per receiving tracked address;
exact repeated entries carry ~1% of total USD and are trusted rather
than second-guessed without chain data). Quarters are **contiguous** from
first to last observed payment — gaps chart as zero, the axis never
silently skips time.

`payments_by_year`: a payment is one distinct on-chain transaction
(unique `hash`, outputs to tracked addresses summed — multi-wallet
transfers collapse). `payments` ≥ 1 per row; `median_usd` is present
only when the year has at least `min_n` payments (production 10; fixture
mode 1) — absence means "not charted", never zero. `catalog.payments` ≤
`catalog.transactions` always.

`families`: Ransomwhere's own labels, neutral identifiers. `top` = up to
8 labeled families ranked descending by all-time confirmed USD; the
literal `"Unlabeled"` bucket (verified but unattributed — the largest
single slice) must NEVER appear in `top`: it ships as
`families.unattributed` and the site discloses it beside the board.
Remaining labeled families pool into `families.other`.
`catalog.families` counts labeled families only. A ranked board is
shipped instead of a per-year share series on purpose: wallets are often
reported long after a campaign ran, so yearly family shares would chart
reporting dates, not activity.

NO `projection` key, ever, although yearly payment counts are a flow:
crowdsourced reports arrive with a lag, so the partial current year
structurally undercounts and the uniform-flow assumption behind "Pace
projections" (above) does not hold. `headline.total_usd` must equal
`catalog.total_usd`; `headline.peak_quarter.usd` must equal the series
maximum. `meta.json` gains an optional `sources.ransomwhere`
`{fetched_at, address_count, tx_count}` block (validated when present).
Validator: `pipeline/extortion_contracts.py` (registered into
`pipeline/contracts.py`'s dispatch).

## site/data/attack_churn.json  (ATT&CK Churn module, all 3 charts)

```json
{
  "generated_at": "...",
  "versions": [
    {"version": "1.0", "released": "2018-01-17",
     "techniques": 187, "subtechniques": 0, "groups": 68, "software": 328,
     "churn": null},
    {"version": "19.1", "released": "2026-05-12",
     "techniques": 222, "subtechniques": 475, "groups": 174, "software": 821,
     "churn": {"added": 9, "deprecated": 2, "revoked": 1}}
  ],
  "headline": {
    "latest_version": "19.1", "released_latest": "2026-05-12",
    "techniques_latest": 222, "subtechniques_latest": 475,
    "first_version": "1.0", "released_first": "2018-01-17",
    "techniques_first": 187, "subtechniques_first": 0
  }
}
```

One entry per release of the MITRE ATT&CK **enterprise** collection
(`mitre-attack/attack-stix-data`), sorted ascending by numeric
`major.minor` version, unique versions, `released` (the date part of the
version's `modified` timestamp in the repo's `index.json`) never
decreasing. Counting rules, applied to the release's STIX 2.1 bundle:
`techniques` = `attack-pattern` objects with `x_mitre_is_subtechnique`
false or absent; `subtechniques` = the flag true; `groups` =
`intrusion-set`; `software` = `malware` + `tool`. All four count **active**
objects only — an object carrying `revoked: true` or
`x_mitre_deprecated: true` is excluded. `churn` diffs the release against
its predecessor by STIX object id over all `attack-pattern` objects
(techniques and sub-techniques together, active or not): `added` = ids new
to the release; `deprecated`/`revoked` = ids present in both whose flag
flipped false→true (an object arriving already deprecated counts once, as
an addition; nothing is ever re-counted). `churn` is `null` when the
release has no predecessor in the index (normally only v1.0). `headline`
restates the first and latest entries (payload-authoritative; consumers
never derive it) and is `null` iff `versions` is empty. `"stale": true`
appears only on `--skip-attack` carry-forwards.

**Reconstruct-losslessly guarantee:** the per-version objects in
`versions[]` are byte-for-byte the pipeline's sync-state entries
(`.cache/attack_state.json`) plus the version string — nothing in the
state is omitted from the output and nothing in the output is derived
beyond `headline`. `pipeline/fetch_attack.reconstruct_state` rebuilds the
full state from this file, so a lost CI cache costs one JSON read instead
of re-downloading ~40 immutable bundles (tens of MB each); only versions
absent from both the cache and this file are ever fetched. Changing this
file's per-version shape therefore REQUIRES updating `reconstruct_state`
and its round-trip test in the same commit. Validator:
`pipeline/attack_contracts.py` (registered into `pipeline/contracts.py`'s
dispatch).

## site/data/naming.json  (Threat-actor Naming Chaos module, both charts)

```json
{
  "generated_at": "...",
  "version": "19.1",
  "released": "2026-05-12",
  "groups": [
    {"name": "APT28", "alt_count": 15,
     "aliases": ["Fancy Bear", "Forest Blizzard", "Sofacy", "..."]}
  ],
  "distribution": [
    {"alt_count": 0, "n": 69},
    {"alt_count": 1, "n": 27}
  ],
  "headline": {
    "total_groups": 174, "groups_with_aliases": 105,
    "total_alias_strings": 418, "distinct_alias_strings": 417,
    "most_renamed": "APT28", "most_renamed_alt_count": 15
  }
}
```

Read from the current enterprise ATT&CK STIX bundle's `intrusion-set`
objects. Each object's `aliases[0]` is the group's canonical `name`; the
**alternates** are every alias that isn't the canonical name (compared by
value, so an upstream reordering can't fold the canonical name into the
count). Only **active** groups count — an object carrying `revoked: true`
or `x_mitre_deprecated: true` is excluded, matching the ATT&CK Churn group
definition.

`groups` is the most-renamed board: only groups with `alt_count >= 1`,
sorted by `alt_count` descending (ties by name), each carrying its
alternate names in `aliases` (length always equals `alt_count`). The page
renders the top thirty; the full board ships here. `distribution` counts
**all** active groups by `alt_count`, gap-filled from zero (one bucket per
count, ascending, unique) so the histogram never skips a value.

`headline` is `null` iff `groups` is empty. When present: `total_groups`
is every active group (equals the summed `distribution`),
`groups_with_aliases` equals `len(groups)`, `most_renamed` /
`most_renamed_alt_count` restate `groups[0]`, and `total_alias_strings` /
`distinct_alias_strings` count the alternate names across the board (with
vs. without de-duplication across groups). `version` / `released` identify
the ATT&CK release read.

Snapshot, not a time series: only the latest bundle is parsed. Alias data
is cached in `.cache/naming_state.json` keyed by ATT&CK version and
reconstructed from this published file when the cache is lost, so a normal
night costs only the `index.json` fetch the ATT&CK Churn stage already
makes; the tens-of-MB bundle downloads only on a new release. No new
upstream — the fetch primitives are reused from `pipeline/fetch_attack.py`.
Validator: `pipeline/naming_contracts.py` (registered into
`pipeline/contracts.py`'s dispatch). `meta.sources.naming`
(`{fetched_at, version, group_count}`) records the release.

## site/data/cwe_top25.json  (CWE Top 25 vs reality module, both charts)

```json
{
  "generated_at": "...",
  "official_year": 2024,
  "official_years": [2023, 2024],
  "window": {"start": 2021, "end": 2025},
  "window_years": 5,
  "min_n": 2000,
  "measured_total": 987654,
  "kev_total": 1234,
  "ranks": [
    {"cwe": "CWE-79", "name": "Cross-site scripting",
     "official_rank": 1, "measured_rank": 2, "measured_n": 54321,
     "measured_share": 5.5, "kev_n": 42},
    {"cwe": "CWE-269", "name": "Improper privilege management",
     "official_rank": 15, "measured_rank": null, "measured_n": 0,
     "measured_share": 0.0, "kev_n": 7}
  ],
  "headline": {
    "official_year": 2024, "window_start": 2021, "window_end": 2025,
    "official_top_cwe": "CWE-79", "measured_top_cwe": "CWE-787",
    "in_measured_top25": 17, "outside_measured_top25": 8,
    "in_kev": 22, "kev_coverage_pct": 71.4
  }
}
```

Three views of the same 25 CWE ids. **OFFICIAL** is MITRE's published CWE
Top 25 for `official_year` — the newest committed year in
`pipeline/cwe_top25_data.py`, a static hand-transcribed list (the module's
only added source; `official_years` lists every committed year, ascending).
**MEASURED** is raw first-listed-CWE prevalence: `agg.cwe_year_counts`
summed over the last `window_years` **complete** calendar years (`window`,
ending the year before `generated_at` — the partial current year cannot
rank a ranking). **EXPLOITED** is `agg.kev_cwe_counts`, the first-listed CWE
of every KEV-listed published record (flat, not windowed — the KEV set is
small).

`ranks` is the official Top-25 in official rank order (`official_rank` is
`1..N` contiguous, one entry per CWE, no dups). `measured_rank` is the CWE's
position among **all** observed classes by windowed prevalence (ties by CWE
number ascending), or `null` **iff** `measured_n` is 0 — an official pick
never seen in the window. `measured_share` is that class's share of
`measured_total` (0–100, 1 decimal); `kev_n` its KEV entry count.

`headline` is `null` **iff** `measured_total < min_n` (a divergence summary
computed on a handful of records would be noise; the offline fixtures pass
`min_n=1`). When present: `official_year` / `window_start` / `window_end`
restate the top-level fields; `official_top_cwe` equals `ranks[0].cwe`;
`measured_top_cwe` is the single most prevalent measured class (which need
**not** be on the list — that is the point); `in_measured_top25 +
outside_measured_top25 == len(ranks)`; `in_kev` (≤ `len(ranks)`) counts
official classes with any KEV entry; `kev_coverage_pct` is the share of
`kev_total` captured by the official list.

Honesty note (also in the site methodology): MITRE's own Top-25 formula is
derived from NVD CVEs joined to CISA KEV, so it is **not** an independent
oracle — there is partial circularity with the KEV cut. The measured cut is
plain first-listed-CWE prevalence and the exploited cut is plain KEV
membership; the **divergence** from the official rank is the story, and the
measured window ships explicitly in `window`. Reads the shared streaming
aggregate — no second corpus pass. Validator:
`pipeline/top25_contracts.py` (registered into `pipeline/contracts.py`'s
dispatch). `meta.sources.top25` (`{fetched_at, official_year, list_count}`)
records the newest committed list and how many years are committed.

## site/data/adp_coverage.json  (ADP Coverage module, all 3 charts)

```json
{
  "generated_at": "...",
  "min_n": 50,
  "months": [
    {"month": "2024-06", "enriched": 8917, "ssvc": 8917, "cvss": 1009,
     "cwe": 1082, "legacy": 938, "backfill": false}
  ],
  "adds": {"total": 165892, "ssvc": 165891, "pct_ssvc": 100.0,
           "cvss": 37780, "pct_cvss": 22.8, "cwe": 32615, "pct_cwe": 19.7},
  "providers": [{"provider": "CISA-ADP", "n": 165892, "pct": 47.4}],
  "headline": {"total_published": 350191, "total_cisa": 165892,
               "pct_cisa": 47.4, "first_month": "2024-06",
               "last_month": "2026-07", "peak_month": "2025-04",
               "peak_enriched": 11556, "sole_enricher": "CISA-ADP",
               "backfill_month_count": 3}
}
```

A CISA-ADP container is matched by `providerMetadata.shortName ==
"CISA-ADP"` OR the program's orgId; the month is the container's own
`providerMetadata.dateUpdated`. `months[]` is contiguous and ascending
from the first observed enrichment month; `backfill` is true when the
month clears `min_n` and at least half its enrichments are legacy
(ID reservation ≥ 2 years older than the enrichment — old-vintage IDs
freshly published the same month count too, see the on-page note).
`adds` counts what the containers contribute: SSVC decisions, CVSS
vectors, CWE tags (shares of `adds.total`, 1 decimal). `providers`
ranks ADP containers by substantive contributions (ssvc/cvss/cwe > 0),
which organically excludes the reference-only CVE Program root
container. `headline` is payload-authoritative; `sole_enricher` is the
top provider's name. Validator: `pipeline/adp_contracts.py` (registered
into `pipeline/contracts.py`'s dispatch).

## site/data/epss_volatility.json  (EPSS Volatility module, all 3 charts)

```json
{
  "generated_at": "...",
  "thresholds": {"lo": 0.001, "mid": 0.01, "hi": 0.05},
  "churn": {
    "weeks": [
      {"week": "2026-W29", "crossed_lo": 2431, "crossed_mid": 812,
       "crossed_hi": 140, "days": 5}
    ]
  },
  "gap": {
    "min_days": 3, "trend_days": 12,
    "prob_moved_pct": 3.4, "pct_moved_pct": 98.1,
    "days": [{"date": "2026-07-13", "prob_moved": 3.1, "pct_moved": 98.2}]
  },
  "movers": {
    "min_delta": 0.1,
    "entries": [{"cve": "CVE-2025-1234", "observed_date": "2026-07-14",
                 "old": 0.12, "new": 0.86, "delta": 0.74}]
  },
  "catalog": {
    "state_model_version": "v2025.03.14", "state_score_date": "2026-07-14",
    "state_size": 268314, "days_observed": 13, "trend_days": 10,
    "resets_quarantined": 1, "gaps_quarantined": 1,
    "anomalies_quarantined": 1,
    "anomaly_rule": {"factor": 5.0, "min_share_pct": 5.0, "min_nights": 5},
    "quarantined": [
      {"date": "2026-07-05", "reason": "reset", "prob_moved_pct": 99.8},
      {"date": "2026-07-09", "reason": "gap", "prob_moved_pct": 2.1},
      {"date": "2026-07-12", "reason": "anomaly", "prob_moved_pct": 14.6}
    ],
    "crossed_totals": {"lo": 9004, "mid": 3110, "hi": 512},
    "first_observed": "2026-07-02"
  }
}
```

Source: CyberMon's own nightly diffs of the EPSS feed (FIRST.org). Each
night the pipeline fingerprints the EPSS snapshot it already fetches for
the rest of the site — per CVE, `[probability, percentile]` from
`EpssData.scores` / `EpssData.percentiles` — and diffs it against the
previous night's fingerprint (**`.cache/epss_volatility_state.json.gz`**, a
CACHE like the NVD sync state — restored by actions/cache, saved only on a
green run, never committed; it also records the feed's `model_version`,
`score_date` and last observed date). It was committed beside the log until
2026-09-07: gzipped because the percentile map re-ranks nightly, which is
exactly why git could not delta it — 2.6 MB of new history every night, ~90%
of the repository after six weeks. A lost cache costs one baseline night and
never touches the log.
Only CVEs present on **both** nights are compared: a CVE new to tonight's
feed has no prior to move from, and its arrival is exactly what drives the
percentile reshuffle. "Moved" means the value changed at the five-decimal
precision EPSS publishes (this module's documented exception to CyberMon's
one-decimal float rule, same as the EPSS Report Card — the point is the
movement of very small numbers).

One **aggregate row per observed EPSS snapshot** appends to
**`site/data/history/epss_volatility.csv`** (columns
`observed_date,model_version,n_scored,n_compared,prob_moved,pct_moved,
crossed_lo,crossed_mid,crossed_hi,top_cve,top_old,top_new,reset`; last run
per date wins, the `nvd_backlog.csv` merge-by-date pattern). Like
`nvd_backlog.csv` it is an **original dataset accumulated by this project**:
FIRST ships only the current daily snapshot, so the night-to-night deltas
are a record only if somebody keeps one. One honesty caveat, stated in the
copy too: the moat is softer than the KEV changelog's — FIRST's dated daily
snapshots ARE publicly archived, so CyberMon is the only *maintained*
per-CVE EPSS churn log, not the only possible source. Distinct from the
EPSS Report Card (module 10), which grades the model's ACCURACY; this
measures its STABILITY.

`crossed_lo/mid/hi` count compared CVEs whose raw probability crossed
`0.001 / 0.01 / 0.05` in either direction (the "≥ threshold" side flipped);
the three are independent, so one big jump counts under all three. `top_*`
is the day's single biggest absolute probability move (the movers board's
raw material). `reset` marks a **model-version reset shock**: when the
feed's `model_version` changes, a new model rescores the whole corpus
overnight and ~everything moves for a reason unrelated to any one CVE — that
row is kept flagged for the audit trail, its top mover suppressed, and it
is **excluded from every trend** (`churn`, `gap`, `movers`, `crossed_totals`),
the same quarantine Silent Rescores applies to its seeding. Two more
quarantines are applied AT BUILD TIME from the log itself (so the same CSV
always yields the same trend, retroactively, with no schema change), and
every quarantined night is listed in `catalog.quarantined` as
`{date, reason, prob_moved_pct}` with `reason` ∈ `reset | gap | anomaly`:
**gap** — the previous logged row is more than one day older, so the diff
pools several snapshots (failed nights in between) and cannot sit in a
per-night series; **anomaly** — a whole-corpus lurch with no model change:
the row's share of compared CVEs whose probability moved exceeds
`anomaly_rule.factor` (5) × the median share of the clean nights AND
`anomaly_rule.min_share_pct` (5), judged only once more than
`anomaly_rule.min_nights` (5) candidate nights exist. A row is named in the
order reset > anomaly > gap. The rule exists because three August-2026
nights (12–16% of the corpus moved, the same CVE flip-flopping with
identical old/new pairs) supplied ~87% of all 1%-line crossings on record.
First-ever run = baseline: no prior state, zero rows, the committed CSV
ships **empty**. State and CSV are persisted together only after a fully
validated run (the `rescore_tracker` discipline; in CI the cache is saved
only when the job succeeds), so they cannot diverge; a re-run against the
same EPSS `score_date` is skipped, and merge-by-date makes it idempotent
regardless. Offline fixture runs keep the state under `<out>/history` so a
test run can never seed or read the live cache.

`churn.weeks` = per-ISO-week (`YYYY-Www`, UTC observation dates)
material-crossing counts over trend rows, gap-filled between the first and
last observed week, sorted, unique; empty until the `min_days` gate opens.
Weekly `crossed_*` must sum to `catalog.crossed_totals`, and weekly `days`
to `catalog.trend_days`. `gap` is the headline: `days` carries the per-day
share of compared CVEs whose percentile moved vs. whose probability moved,
and `prob_moved_pct`/`pct_moved_pct` their record averages; both averages
are null and `days` is `[]` **exactly** while `trend_days < min_days`
(production `min_days` 3; fixture mode 1) — below the gate the site renders
a placeholder from `trend_days`, never a fake line. `movers.entries` = the
biggest single-day probability moves on record (one per night, `|delta| >=
min_delta`, production `0.1`), ranked by magnitude descending; `delta ==
new − old`. `catalog` is the audit block: `days_observed == trend_days +
len(quarantined)`, the three `*_quarantined` counts match the list's
reasons, `quarantined` is date-sorted and unique, `anomaly_rule` equals the
constants above, `crossed_totals` carries exactly `{lo, mid, hi}`, and
`first_observed` is null exactly when the log is empty — the record starts
at first deploy, and the file says so rather than faking depth. No pace
projection: the record is launch-thin and the movement is nightly-batched.
Validator: `pipeline/epssvol_contracts.py` (registered into
`pipeline/contracts.py`'s dispatch).

**Launch provenance note (dated, do not remove):** the module merged on
2026-07-18 with an EMPTY event CSV but a PRE-SEEDED fingerprint state
(committed in the launch PR from a dev run against the real 2026-07-17
FIRST feed, 349,158 fingerprints). The first nightly therefore diffed
2026-07-17 → 2026-07-18 and logged a real row on night one — the data is
genuine FIRST data on both sides of that first diff; only the state's
origin differs from the every-night-since pattern.


## site/data/kev_guards.json  (Security Products module, all 3 charts)

```json
{
  "generated_at": "...",
  "min_n": 10,
  "min_vendor_entries": 5,
  "years": [
    {"year": 2021, "total": 311, "security": 44, "pct_security": 14.1}
  ],
  "vendors": [
    {"vendor": "Fortinet", "entries": 26, "security_entries": 26,
     "pct_security": 100.0, "first_added": "2021-11-03",
     "last_added": "2026-04-13", "median_gap_days": 42.0}
  ],
  "ransomware": {
    "security": {"total": 188, "known": 70, "pct_known": 37.2},
    "other": {"total": 1447, "known": 259, "pct_known": 17.9}
  },
  "catalog": {"total": 1635, "security": 188, "pct_security": 11.5,
              "classifier_version": 1, "classifier_rules": 32}
}
```

Every KEV entry is classified by `pipeline/security_products.py` — a
curated, versioned table of security vendors plus product-keyword rules
for mixed vendors (the decision rule and every judgment call live in
that module's docstring; the table is data, reviewable in the repo).
`catalog` is the audit block: whole-catalog totals plus the
`classifier_version`/`classifier_rules` that produced them, so any
published share is traceable to the classifier revision behind it.

`years` (hero): per `dateAdded` calendar year, entries added (`total`),
entries classified as security products (`security` ≤ `total`), and
`pct_security`. ALL cohorts belong, the 2021–22 seeding era included —
like `kev_ransomware`, the catalog is read as a snapshot and the
classification rides on the entry itself. Years with fewer than `min_n`
entries are omitted (production 10; fixture mode 1); sorted, unique.
Entries with an unparseable `dateAdded` join no year but still count in
`catalog` and `ransomware`.

`vendors` (recidivism board): every vendor label with at least
`min_vendor_entries` catalog entries (production 5; fixture mode 1).
Labels are whitespace-normalized but NEVER merged (Pulse Secure stays
distinct from Ivanti — the catalog's attribution is the record).
`median_gap_days` is the median of day gaps between consecutive
`dateAdded` values (0.0 = same-day bulk additions), `null` iff the
vendor has a single dated entry. Since 2026-09-08 each row also carries
`dated_entries` (int, 1..`entries`: entries whose `dateAdded` parsed), and
the null rule is keyed on it (`median_gap_days` is null iff
`dated_entries == 1`); `entries ≥ min_vendor_entries` and every
`years[].total ≥ min_n` are validated. `first_added` ≤ `last_added`. Sorted by
`entries` descending, ties by casefolded vendor name; vendor names
unique. The site flags rows with `pct_security` ≥ 50 as security-vendor
rows.

`ransomware`: the `knownRansomwareCampaignUse` split ("Known" vs
anything else, missing never counts — `kev_ransomware`'s rule) across
the classifier's two halves; `security.total + other.total` must equal
`catalog.total`, so nothing is dropped silently. No CVE-corpus join
anywhere in this file. Validator: `pipeline/guards_contracts.py`
(registered into `pipeline/contracts.py`'s dispatch).

## site/data/epss_report.json  (EPSS Report Card module, all 3 charts)

```json
{
  "generated_at": "...",
  "min_n": 10,
  "model_eras": [
    {"label": "v1", "model_version": "v1 (pre-header daily CSVs)",
     "from": "2021-04-14", "to": "2022-02-03"},
    {"label": "v5", "model_version": "v2026.06.15",
     "from": "2026-06-15", "to": null}
  ],
  "grade_by_year": [
    {"year": 2023, "graded": 160,
     "n_below_1pct": 90, "n_1_to_10pct": 40, "n_above_10pct": 30,
     "pct_below_1pct": 56.3, "pct_1_to_10pct": 25.0,
     "pct_above_10pct": 18.8, "ungradeable": 21, "pending": 6}
  ],
  "distribution": {
    "buckets": ["<0.1%", "0.1-1%", "1-10%", "≥10%"],
    "by_model": [
      {"model": "v3", "n": 340,
       "counts": {"<0.1%": 88, "0.1-1%": 112, "1-10%": 84, "≥10%": 56}}
    ]
  },
  "percentiles": {
    "buckets": [{"bucket": "0-25", "n": 120, "pct": 8.6}],
    "n": 1390, "bottom_half": {"n": 480, "pct": 34.5},
    "median_percentile": 68.4
  },
  "catalog": {
    "total": 1635, "graded": 1400,
    "ungradeable": {"pre_epss": 0, "listed_before_publication": 150,
                    "no_prior_score": 55},
    "pending_backfill": 30
  },
  "headline": {"graded": 1400, "pct_below_1pct": 43.1,
               "latest_year": 2025, "graded_latest": 180,
               "pct_below_1pct_latest": 61.1},
  "entries": [
    {"cve": "CVE-2021-40438", "date_added": "2021-11-03",
     "score_date": "2021-11-02", "epss": 0.35064, "percentile": 0.98923,
     "model": "v1", "reason": null},
    {"cve": "CVE-2021-44228", "date_added": "2021-12-10",
     "score_date": "2021-12-09", "epss": null, "percentile": null,
     "model": null, "reason": "no_score_for_date"}
  ]
}
```

The grade: for every KEV catalog entry, the EPSS score of the **day
before** its `dateAdded` (`score_date = dateAdded − 1 day`), fetched from
FIRST's historical API (`api.first.org/data/v1/epss?cve=…&date=…`) exactly
once per `(cve, date_added)` pair — historical scores are immutable. The
API returns no model version; `model` is derived from `score_date` via
`model_eras` AT BUILD TIME on every load path (the label stored in the
sync state is a hint only), and the contract enforces
`model == model_label(score_date)` for every scored entry, so a late fix
to the era table corrects the published file instead of leaving entries
mislabeled forever. A null-score fact is never recorded for a `score_date`
newer than the current feed's `score_date` (the pair stays pending) or
within 3 days of the run date (FIRST loads late some days); those pairs
retry the next night. `model_eras` is encoded in
`pipeline/fetch_epss_history.py` (verified
against the version headers of the daily CSVs; the newest era is
open-ended, `to` null, and the nightly warns loudly when the current
feed's `model_version` is one the table does not know).

`entries[]` carries the raw per-pair facts, sorted by
`(date_added, cve)`, unique: either a scored fact (`epss`/`percentile`
raw 0–1 floats at up to **5 decimals** — a documented exception to the
1-decimal rule, since sub-10% probabilities are the whole point;
`percentile` may be null on early-era rows) or an explicit
null-score fact (`epss`/`percentile`/`model` all null, `reason` ∈
`pre_epss` / `no_score_for_date` — what was known at fetch time).
`score_date` must equal `date_added − 1 day` on every entry.

`grade_by_year` groups by `dateAdded` year (ascending, unique): band
counts over **graded** entries (`epss < 0.01` / `< 0.10` / `>= 0.10`,
lower edges inclusive; counts sum to `graded`), plus that year's
`ungradeable` and `pending` counts for coverage honesty. Years with fewer
than `min_n` graded entries are omitted (production 10; fixture mode 1).
`distribution` reuses score_vs_reality's EPSS buckets, split by model era
(eras in release order, only eras with graded entries, per-era counts sum
to `n`, per-era `n` sums to `catalog.graded`) — v1..v5 are different
models and are never pooled silently. `percentiles` pools eras
deliberately (percentiles rank each day's whole scored corpus, so they ARE
comparable across models): fixed buckets `0-25, 25-50, 50-75, 75-90,
90-99, 99-100` over graded entries carrying a percentile;
`median_percentile` null iff `n` 0.

`catalog` is the audit trail: `graded + Σungradeable + pending_backfill ==
total` always. `ungradeable` carries exactly three keys: an entry listed
before (or the day) its CVE record published can have no prior score and
is NEVER a miss (`listed_before_publication`, classified via the corpus's
datePublished join); `no_prior_score` is everything else the API had no
row for (unmatched CVEs included); `pre_epss` is a score date before
2021-04-14 (impossible for real KEV dates, kept for honesty).
`pending_backfill` = pairs not yet looked up — the one-time historical
backfill is batch-capped (`--epss-backfill-batch`, default 30/run), and
the site renders pending counts rather than pretending coverage.
`headline` is payload-authoritative (latest complete `grade_by_year` year,
falling back to the newest charted year; null iff `graded` 0). `"stale":
true` appears only on `--skip-epss-report` carry-forwards.

**Reconstruct-losslessly guarantee** (attack-module pattern): the
per-entry objects in `entries[]` are exactly the pipeline's sync-state
records (`.cache/epss_report_state.json`) plus the key fields — nothing in
the state is omitted and nothing in the output's `entries[]` is derived.
`pipeline/fetch_epss_history.reconstruct_state` rebuilds the full state
from this file, so a lost CI cache costs one JSON read instead of ~450 API
requests. Changing the per-entry shape therefore REQUIRES updating
`reconstruct_state` and its round-trip test in the same commit. Validator:
`pipeline/epss_report_contracts.py` (registered into
`pipeline/contracts.py`'s dispatch).

## site/data/kev_changelog.json  (KEV Changelog module, all 3 charts)

```json
{
  "generated_at": "...",
  "min_n": 10,
  "months": [
    {"month": "2023-12", "due_date": 0, "ransomware_flag": 206,
     "text": 134, "removed": 6, "total": 346}
  ],
  "flips": {
    "total": 285, "reversals": 0,
    "by_month": [{"month": "2023-12", "flips": 206, "cumulative": 206}],
    "lag": {"n": 285, "median_days": 626.0,
            "p25_days": 400.0, "p75_days": 768.0},
    "step_month": "2023-12", "step_month_flips": 206,
    "total_after_step": 79,
    "lag_post_step": {"n": 79, "median_days": 437.5,
                      "p25_days": 124.2, "p75_days": 1107.0}
  },
  "board": {
    "most_edited": [
      {"cve": "CVE-2019-11510", "vendor": "Ivanti",
       "product": "Pulse Connect Secure", "edits": 12,
       "last_change": "2025-12-22"}
    ],
    "removals": [
      {"cve": "CVE-2022-31460", "vendor": "Owl Labs",
       "product": "Meeting Owl Pro and Whiteboard Owl",
       "listed": "2022-06-08", "removed": "2023-12-11"}
    ]
  },
  "catalog": {
    "entries": 1637, "removed_total": 9,
    "events_total": 4240, "edits_total": 2905,
    "additions_excluded": 1335,
    "first_observed": "2021-12-23", "last_observed": "2026-07-11",
    "backfill_captures": 53
  },
  "headline": {"edits_total": 2905, "edits_per_100_entries": 177.5,
               "pct_flag_flips": 9.8}
}
```

CISA edits the KEV catalog in place. The catalog page and its feeds carry
no changelog; CISA's public `cisagov/kev-data` git repository holds the
CSV/JSON with commit-level history (synchronized on weekdays), which is
whole-file diffs, not a per-entry, per-field record. This module keeps
that normalized, searchable event ledger (seeded from Wayback captures
before the nightly diffs). Every run fingerprints each catalog entry — `dueDate`,
`knownRansomwareCampaignUse` (normalized Known/Unknown; a missing field
never reads as Known), `vendorProject`, `product`, `vulnerabilityName`
verbatim; `shortDescription`, `requiredAction`, `notes` as 12-hex-char
sha256 hashes of the whitespace-normalized text — and diffs the fresh
catalog against the committed state. Each difference is one event:
`added`, `removed`, `field_changed` (old/new logged verbatim) or
`text_changed` (hash-tracked; the event never carries the text).

**Committed history files (both under `site/data/history/`):**

* `kev_changelog.csv` — the append-only event log (columns:
  `observed_date,cve,change_type,field,old,new,granularity`). Like
  `nvd_backlog.csv`, this is an **original dataset accumulated by this
  project and it CANNOT be regenerated as it stands**: the catalog feeds
  publish only the current snapshot, so the nightly observation dates on
  live events exist nowhere else (a re-derivation from `kev-data`
  commits would be a different record with its own dating). The
  Wayback-seeded prefix could be rebuilt from the Internet Archive at
  capture granularity; everything observed live has this repo as its
  only copy (the weekly `data-backup-*` tags cover it).
* `kev_state.json` — the compact per-entry fingerprint state
  (`version`, `baseline_date`, `last_observed`, `backfill`
  `{captures, watermark, complete}`, `entries`, and a `removed` ledger
  that remembers every entry observed leaving the catalog: removals are
  logged AND retained, never silently dropped).

Both are written by `__main__.run()` **only after every output validates**
(the `nvd_backlog.csv` discipline), via `pipeline.kev_changelog.persist`.

**Granularity semantics** (per event, last CSV column): `daily` events
are dated to the nightly run that first observed them (missed nights pool
changes on the next run's date); `capture` events come from the one-time
Wayback backfill (`--kev-changelog-backfill N`, integrator-run once, CI
never — default 0 contacts nothing) and are dated to the FIRST Internet
Archive capture showing the change — the true date lies between that
capture and the one before. The record's first observation is a baseline:
state written, zero events. While a batch-capped backfill is incomplete,
the live diff is skipped (diffing today's catalog against a
half-backfilled state would date years of edits to one night); snapshot
bodies are cached in `.cache/kev_wayback/` so a rerun never refetches.

`months` (hero): edits per month by category — `due_date`,
`ransomware_flag`, `text` (text-field hash changes plus
vendor/product/name wording changes), `removed` — contiguous ascending
labels (gap months at zero), per-month categories sum to `total`, month
totals sum to `catalog.edits_total`. **Additions are logged but never
charted as edits** (catalog growth is the system working; the exclusion
is disclosed as `catalog.additions_excluded`, and
`edits_total + additions_excluded == events_total` always).

`flips`: Unknown→Known changes of the ransomware flag. `total` and
`by_month` are ledger-faithful (every logged flip event; `by_month` is the
cumulative series whose running sum ends at `total`); `lag` measures
`observed_date − dateAdded` in days per flip — `median/p25/p75` are
published only with `n >= min_n` flips (production 10; fixture mode 1),
null below (thin data renders honestly). Known→Unknown changes are
counted as `reversals`, disclosed, never netted.

The structural step: CISA added the flag column in October 2023, so the
first capture carrying it flips every already-flagged entry at once —
schema initialization, not reassessments. Since 2026-09-08 the block
carries `step_month` (the first month with flips, `"2023-12"` in
production; since 2026-09-20 it is set only when that month holds a
capture-dated flip, and is null for a record built from nightly diffs
alone) and `lag_post_step`, the same `{n, median_days, p25_days,
p75_days}` shape as `lag` over flips observed AFTER the step month (equal
to `lag` when there is no step; null stats below `min_n`). Since
2026-09-20 it also carries (optional; older editions lack them and the
site derives the same split from `by_month`) `step_month_flips` — the
step month's flip count, equal to `by_month[0].flips` when `step_month`
is set and 0 otherwise — and `total_after_step` (`total −
step_month_flips`), the headline count on the site. The validator
requires the two to reconcile with `total`.

`board`: `most_edited` — top entries by logged edit count (field changes
+ text revisions; additions/removals never inflate it), sorted
descending, ties by CVE id, with `last_change`; `removals` — every entry
in the state's removed ledger (`listed` may be an empty string when the
removed entry's dateAdded was unusable), sorted by removal date, one row
per CVE, `len == catalog.removed_total`. `headline` is null iff there
are no entries or no edits; `headline.pct_flag_flips` is the flag-flip
share of edits with the step month's flips taken out of both numerator
and denominator (`total_after_step / (edits_total − step_month_flips)`) —
since 2026-09-20; earlier editions divided every flip by every edit, so
the committed value drops at the first rebuild. Validator:
`pipeline/kev_changelog_contracts.py` (registered into
`pipeline/contracts.py`'s dispatch).

`flag_lag` (additive since 2026-09-22; older editions lack it and the
section shows a no-block card) — the ransomware-flag lag section:

```json
"flag_lag": {
  "step_month": "2023-12", "excluded_step": 206,
  "n_capture": 78, "n_daily": 32, "unusable": 0, "went_back": 0,
  "overall": {"n": 110, "median_days": 437.5,
              "p25_days": 124.2, "p75_days": 1107.0},
  "buckets": [{"label": "0-30d", "lo": 0, "hi": 30,
               "capture": 5, "daily": 4}],
  "by_year": [{"year": 2021, "capture": 6, "daily": 8, "n": 14,
               "median_days": 1721.0, "p25_days": 1303.0,
               "p75_days": 1746.0}]
}
```

The cohort is every Unknown→Known flip outside the step month (the same
rule as `lag_post_step`; `excluded_step` equals `step_month_flips`). Each
lag is `observed_date − dateAdded` in days — an upper bound, since the
flip is dated to its first observation; `n_capture`/`n_daily` split the
cohort by granularity (capture-dated lags are loose upper bounds).
`buckets` tile 0 days upward contiguously (the last is open-ended, `hi:
null`) and sum per granularity to `n_capture`/`n_daily`; `by_year` groups
by the year of `dateAdded`, contiguous ascending, with stats null below
`min_n`. `unusable` counts flips with no parseable `dateAdded` or a
negative lag (never bucketed); `went_back` counts cohort flips followed by
a later Known→Unknown change of the same entry. The validator requires
`n_capture + n_daily + unusable == flips.total − excluded_step`.


## site/data/observatory.json  (Mutation Observatory instrument)

```json
{
  "generated_at": "...",
  "base_date": "2021-12-23", "last_observed": "2026-09-22",
  "missed_nights": ["2026-08-02", "2026-08-28", "2026-08-29"],
  "kinds": ["kev_added", "kev_removed", "kev_flag", "kev_due",
            "kev_field", "kev_text", "rescore", "version_shift",
            "first_score", "score_removed", "epss_move"],
  "kind_source": ["kev", "kev", "kev", "kev", "kev", "kev", "rescore",
                  "rescore", "rescore", "rescore", "epss"],
  "granularities": ["daily", "capture", "pooled"],
  "sources": {
    "kev": {"first_observed": "2021-12-23", "capture_until": "2026-06-30",
            "nightly_from": "2026-07-11", "events": 4360},
    "rescore": {"first_observed": "2026-07-15", "events": 5412},
    "epss": {"first_observed": "2026-07-18", "events": 55, "nights": 62,
             "excluded_reset": 0, "excluded_anomaly": 7,
             "excluded": ["2026-08-23", "..."],
             "missed": ["2026-08-01", "2026-08-27", "..."]}
  },
  "counts": {"kev_added": 1415, "first_score": 5304, "...": 0},
  "cves": 7157,
  "events": ["26|CVE-2013-3900|0||1",
             "1734|CVE-2026-81627|6|v3.1 6.7->v3.1 8.2 (redhat)|0"]
}
```

One event stream over CyberMon's own histories, built by
`pipeline/observatory.py` from the merged logs the run persists
(`rescore_log.csv`, `kev_changelog.csv` + the KEV state's backfill block,
`epss_volatility.csv`) — no fetch, no state, deterministic. Each event is
one `|`-joined string, `day|cve|kind|detail|granularity`: `day` is the
offset in days from `base_date`, `kind` and `granularity` index into
`kinds` / `granularities`, `detail` is the change as `old->new` (KEV
value fields, rescores with the CNA in parentheses, EPSS probabilities),
the field name for a KEV text revision, the score for a first score, and
empty for a KEV addition/removal; a `|` inside KEV text is written `/`.
(Column arrays under the pipeline's `indent=1` would cost ~0.6 MB; this
is ~470 KB raw, ~52 KB gzipped.)

Every date is the event's **first observation** by CyberMon: `daily` (the
nightly run), `capture` (KEV only — the first Internet Archive capture
showing the change; it happened at or before that date, never after
`sources.kev.capture_until`), `pooled` (EPSS only — the first night after
missed nights, the EPSS module's `gap` class). EPSS nights the EPSS
module quarantines as `reset` or `anomaly` contribute no event and are
counted in `sources.epss`. `sources.*.first_observed` says when each
history begins (KEV: the state's baseline capture; rescores: the first
logged event; EPSS: the first logged night); the validator rejects any
event dated before its history began, checks the encoding and the
day-sorted order, and reconciles `counts`, `sources.*.events` and `cves`
with the events shipped. Validator: `pipeline/observatory_contracts.py`.

**Missed nights** (the page draws them as empty slots, never as zero).
The three logs hold rows only for nights with events, so `missed_nights`
names the nights with no nightly run, from the first nightly KEV diff or
score event (whichever is earlier) to `last_observed`. The run record is
the union of the per-night logs that get a row on every successful run
(`nvd_backlog.csv`, `botnet_c2.csv`, the roster state's `size_history`),
plus tonight and any night with a nightly KEV or score event; nights
before the run record's first date are never listed. EPSS is dated by
score date, so its lane has its own lists: `sources.epss.missed` (score
dates between the log's first and last night with no row) and
`sources.epss.excluded` (the `reset` and `anomaly` nights). The validator
checks that each list is sorted without repeats, that `excluded` holds
every reset and anomaly night, and that no event the page would hide sits
on a listed date.


## site/data/cna_roster.json  (CNA Roster History module, all 3 charts)

```json
{
  "generated_at": "...",
  "roster_size": {
    "min_n": 2, "current": 530, "net_change": null,
    "first_observed": "2026-07-18",
    "series": [{"date": "2026-07-18", "size": 530}]
  },
  "roster_flux": {
    "months": [{"month": "2026-07", "onboarded": 0, "departed": 0,
                "renamed": 0, "scope_changed": 0}],
    "totals": {"onboarded": 0, "departed": 0, "renamed": 0,
               "scope_changed": 0},
    "events_total": 0, "first_observed": null
  },
  "roster_mix": {
    "total": 530,
    "by_type": [{"label": "Vendor", "n": 432},
                {"label": "Open Source", "n": 142}],
    "by_role": [{"label": "CNA", "n": 529}, {"label": "Root", "n": 12}],
    "by_tlr": [{"label": "mitre", "n": 443}, {"label": "CISA", "n": 85}],
    "by_root": [{"label": "n/a", "n": 382}, {"label": "icscert", "n": 83}],
    "by_country": [{"label": "USA", "n": 281}, {"label": "Germany", "n": 26}]
  },
  "headline": {"roster_total": 530, "top_type": "Vendor", "top_type_n": 432,
               "country_count": 44, "root_count": 7, "mitre_n": 443,
               "cisa_n": 85, "assigning_n": 529}
}
```

The CVE Program publishes its current CNA/root roster and no accreditation
dates. The roster file carries no changelog of its own, but it lives in the
CVEProject/cve-website git repository, whose commit history is the upstream
record of every edit; what exists nowhere else is a normalized ledger of
onboardings, departures, renames and scope changes, which this module
accumulates from its first snapshot. Source: the
roster JSON that powers cve.org's List of Partners
(`raw.githubusercontent.com/CVEProject/cve-website/dev/src/assets/data/CNAsList.json`,
~530 orgs; the `cveawg.mitre.org/api/org` CVE Services endpoint requires an
authenticated `CVE-API-ORG` header and is not usable for public aggregates,
and `cve.org/api/?action=getOrgs` returns only the SPA HTML shell). Roster
data is CVE Program data — the same source family as the CVE List this site
already aggregates — and the program's terms permit reuse of the published
data. Fields read: `shortName` (the natural key — unique; the assigner id
CVE records carry; `cnaID` is NOT guaranteed unique and is an identity
attribute — where it IS unique on both sides of a diff it lets a shortName
change be recognised as a rename), `organizationName`, `scope`, `country`,
`CNA.type`, `CNA.roles` (only `CNA` and `CNA-LR` assign CVE IDs —
`fetch_cna_roster.ASSIGNING_ROLES`), `CNA.TLR` and `CNA.root`.

**Committed history files (both under `site/data/history/`):**

* `cna_roster.csv` — the append-only churn log (columns
  `observed_date,short_name,change_type,org,country,type,from_short_name`;
  the last column, added 2026-09-20, is filled for `renamed` rows only and
  read as empty from files written before it existed). Like
  `nvd_backlog.csv`, this is a **normalized dataset accumulated by this
  project**; the raw roster edits could be replayed from the roster file's
  git history, but this ledger is not regenerated and the weekly
  `data-backup-*` tags cover it.
* `cna_roster_state.json` — the compact state: the per-org fingerprint
  (org name, country, type label, a 12-hex-char scope hash and, since
  2026-09-20, the `cnaID`) as of the last snapshot, the `size_history`
  series (one `[date, size]` per observed date — chart 1 is drawn from it),
  and the baseline/last-observed dates.

Both are written by `__main__.run()` **only after every output validates**
(the `nvd_backlog.csv` discipline), via `pipeline.cna_roster.persist`. A
fresh roster that lost more than half the orgs is refused as a broken fetch
rather than mass-logging departures.

Event taxonomy: `onboarded` = a `shortName` observed for the first time —
**first-observed, not accredited-on**, because no accreditation date is
published, so the very first run logs ZERO events (no prior snapshot to
diff); `departed` = a `shortName` present last snapshot, gone now;
`renamed` (added 2026-09-20) = a departed and an onboarded `shortName` that
are one organization — same `cnaID`, unique within both snapshots, and
agreeing on organization name, scope hash, or country plus type — logged
as one row (`from_short_name` = the old key) instead of the pair;
fingerprints stored before the `cnaID` landed never pair;
`scope_changed` = an org present in both whose `scope` text changed
(compared by the stable hash — the event records that the scope moved, not
the prose).

`roster_size` (hero): the size series from the committed `size_history`,
sorted, unique dates, `current == series[-1].size`,
`first_observed == series[0].date`. `net_change` (`series[-1] − series[0]`,
may be negative) is null exactly while the series holds fewer than `min_n`
points (production 2) — the record starts as a single point tonight and the
site renders the thin-start placeholder rather than a fake trend.
`roster_flux`: onboardings/departures/renames/scope changes per calendar
month, contiguous ascending labels (gap months at zero); per-month counts
sum to `totals` per type, `totals` sum to `events_total`; `first_observed`
is null exactly when the log is empty (`renamed` keys are optional on
editions before 2026-09-20 and read as 0). `roster_mix` (real from day
one): today's composition. `by_type` and `by_role` (optional before
2026-09-20) are **flattened** tallies (an org counts once per type / role
it holds, so they may sum above `total`); `by_tlr`, `by_root`, `by_country`
are clean partitions that sum to `total`; each breakdown is `[{label, n}]`
sorted by `n` descending, `n >= 1`, unique labels. `headline` summarizes the
composition (always present — the roster is never empty): `roster_total ==
roster_mix.total` counts every org LISTED while `assigning_n` (optional
before 2026-09-20, `<= total`) counts those holding an assigning role, CNA
or CNA-LR; `top_type`/`top_type_n` mirror `by_type[0]`,
`country_count == len(by_country)` minus the `n/a` bucket when one is
present (orgs that list no country stay visible in `by_country` but are not
a country), and `mitre_n + cisa_n <= total`.
Validator: `pipeline/roster_contracts.py` (registered into
`pipeline/contracts.py`'s dispatch).

## site/data/time_to_poc.json  (Time to PoC module, all 3 charts)

```json
{
  "generated_at": "...",
  "hero": {
    "matched": {"dated_cves": 27932, "matched_cves": 27889, "unmatched_cves": 43, "retroactive_cves": 2683},
    "years": [
      {"year": 2025, "n": 197, "median_days": 38.0, "p25_days": 7.0, "p75_days": 127.0, "pct_negative": 4.1, "pct_within_week": 25.9}
    ],
    "headline": {"latest_year": 2025, "median_days_latest": 38.0, "pct_negative_latest": 4.1, "baseline_year": 2015, "median_days_baseline": -1.0}
  },
  "kev_preempt": {
    "cutoff": "2023-01-01",
    "total_kev": 1717,
    "trend": {"with_poc_date": 121, "preempted": 67, "pct_preempted": 55.4},
    "seeding": {"with_poc_date": 329, "preempted": 318, "pct_preempted": 96.7},
    "years": [
      {"year": 2024, "total_added": 186, "with_poc_date": 33, "preempted": 18, "pct_preempted": 54.5}
    ]
  },
  "coverage": {
    "window_year": 2025,
    "retroactive_excluded": 3631,
    "buckets": [
      {"bucket": "9.0-10.0", "total": 4111, "with_poc": 205, "pct": 5.0, "with_detection": 182}
    ],
    "unscored": {"total": 2955, "with_poc": 1, "pct": 0.0, "with_detection": 0}
  },
  "catalog": {"exploitdb": {"entries": 47160, "with_cve": 27425, "cves": 25086, "dated_cves": 25086}, "metasploit": {"modules": 7180, "with_cve": 3115, "exploit_modules_with_cve": 2409, "cves": 2573, "other_cves": 637, "dated_cves": 0, "disclosure_dated_cves": 3047}, "nuclei": {"templates": 4432, "cves": 4432}, "exploit_cves": 25978, "union_cves": 29608, "dated_cves": 25086, "matched_in_corpus": 25932}
}
```

### `arming` — the like-for-like clock (added for module 21)

Since 2026-09-08 the block also carries `min_n` (int ≥ 1, production 30 via
`ARMING_MIN_N`, fixture runs 1): every charted `years[]` row has
`n ≥ min_n`. `observed_through` is a real `YYYY-MM-DD`,
`ingestion_allowance_days` an int ≥ 0, and each row's `provisional` is
re-derived by the contract as `observed_through < YYYY-12-31 +
ingestion_allowance_days` rather than trusted.

```json
"arming": {"horizon_days": 90, "observed_through": "2026-05-07",
           "years": [{"year": 2005, "n": 1173, "median_days": -2.0,
                      "pct_within_week": 97.0, "pct_negative": 85.8}]}
```

The `hero` series is the honest raw record but is NOT comparable across
years. This section makes it comparable, by fixing two distinct things:

* **Cohort maturity (right-censoring).** The hero cohort is "CVEs that
  have a public PoC", so a 2019 record has had years to qualify and one
  published last month has had weeks. Here every cohort is cut at
  `generated_at - horizon_days`, so all of them have had exactly the
  same time to arm — which is what lets a part-finished current year
  appear at all.
* **Back-catalogued exploits.** The window is bounded BELOW as well as
  above. A gap of -4,452 days is an old exploit finally receiving a CVE
  id — a cataloguing event, not a fast one — and it drags a one-sided
  median arbitrarily negative (on the old mixed-source clock it is why
  the raw 2025 median read -12d off a p25 of -4,452). The validator enforces `|median_days| <=
  horizon_days`: a value outside the window means the lower bound was
  lost and the drag is back.

**Deliberately not a rate over all published CVEs.** That figure falls
from ~45% to under 1% across the record, almost entirely because annual
volume grew from ~5,700 to ~40,000 — a coverage story (which the
`coverage` section already tells) masquerading as a speed one.

**Bias it does NOT fix**, carried in the page copy: tracker INGESTION
lag. Exploit-DB adds entries for older disclosures over time, so the
newest cohort is missing arming that will surface later and reads
slightly slow. The newest cutoff's verdict is provisional for this
reason. `pct_negative <= pct_within_week` is enforced here as on the
hero cohort (every negative gap is also under seven days).

## site/data/botnet_weather.json  (Botnet Weather module, all 3 charts)

```json
{
  "generated_at": "...",
  "c2_weather": {
    "first_observed": "2026-07-21",
    "families": ["Emotet", "QakBot"],
    "series": [{"date": "2026-07-21",
                "online": {"Emotet": 0, "QakBot": 1},
                "listed": {"Emotet": 1, "QakBot": 4},
                "online_total": 1, "listed_total": 5}],
    "current_online": 1, "current_listed": 5
  },
  "c2_today": {
    "snapshot_date": "2026-07-21", "listed_total": 5, "online_total": 1,
    "families": [{"label": "QakBot", "listed": 4, "online": 1},
                 {"label": "Emotet", "listed": 1, "online": 0}],
    "countries": [{"label": "US", "n": 3}, {"label": "GB", "n": 1},
                  {"label": "JP", "n": 1}],
    "asns": [{"label": "AMAZON-AES", "n": 2},
             {"label": "DIGITALOCEAN-ASN", "n": 2},
             {"label": "SAKURA-B SAKURA Internet Inc.", "n": 1}]
  },
  "c2_age": {
    "snapshot_date": "2026-07-21", "n": 5,
    "median_age_days": 169, "oldest_age_days": 1508,
    "buckets": [{"label": "under 30 days", "n": 0},
                {"label": "30–90 days", "n": 0},
                {"label": "90 days – 1 year", "n": 4},
                {"label": "1–2 years", "n": 0},
                {"label": "over 2 years", "n": 1}]
  },
  "catalog": {
    "snapshot_size": 5, "online_now": 1,
    "families": ["Emotet", "QakBot"], "family_count": 2,
    "first_date": "2026-07-21", "last_date": "2026-07-21",
    "days_observed": 1
  }
}
```

Sources (all public index files, all shipping their full history, so the
stage refetches statelessly every night — the APNIC pattern; downloads are
cached per UTC day in `.cache/poc/`, ~23 MB total; `pipeline/fetch_poc.py`):

* **Exploit-DB index CSV**
  (`gitlab.com/exploit-database/exploitdb` → raw `files_exploits.csv`,
  ~10 MB, ~47k rows) — CVE ids extracted from the semicolon-separated
  `codes` column (~58% of rows carry at least one). A PoC is dated by
  `date_published` — the archive's record of when the exploit was
  published, which can predate `date_added` (when it entered the
  archive); the choice is stated in the page methodology.
* **Metasploit module metadata**
  (`raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json`,
  ~11 MB, ~7.1k modules) — CVE ids from `references`, classified by the
  module's `type`: only `exploit` modules are exploit code
  (`catalog.metasploit.cves`, `exploit_modules_with_cve`); auxiliary
  scanners, post modules and the rest are a separate non-exploit
  artifact set (`other_cves`, in `union_cves` but never in
  `exploit_cves`). `disclosure_date` dates the DISCLOSURE the module
  targets, not the module's merge (module merge dates would need git
  history, which the pipeline never clones), so it is a
  vulnerability-disclosure date: reported as `disclosure_dated_cves` for
  the audit and **never used to date exploit code** — `dated_cves` is 0
  by construction and the validator enforces it. (Until 2026-09-20 it
  fed the first-PoC clock as a stand-in; that mixed a disclosure event
  into an artifact clock and was removed. Editions before the split lack
  the new keys and carry the old mixed dating.) Placeholder dates
  (`1900-01-01`, anything before 1988-01-01) are ignored.
* **Nuclei templates CVE index**
  (`raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json`,
  ~2 MB JSONL, ~4.2k CVE-keyed templates) — DETECTION templates, not
  exploits, and NO dates published: Nuclei contributes only the separate
  `with_detection` count in `coverage`, never exploit coverage or dating.

Parsing is lenient per row/line but a source yielding zero CVE-linked
entries fails the run loudly (`ValueError`). Per CVE, the **first public
PoC date** = the earliest Exploit-DB `date_published`, the one source
that dates the artifact itself. The corpus join reuses the shared
streaming pass: `Aggregator.poc_published_dates` (ids with tracked
exploit code — `PocData.exploit_ids`, an Exploit-DB entry or a Metasploit
exploit module → `datePublished`, the exact mirror of the KEV join),
`Aggregator.poc_flood` (per publication year, exploit-covered records per
severity bucket — the same bucket assignment as `flood`, so coverage can
never re-bucket) and `Aggregator.detection_flood` (the same tally over
`PocData.nuclei_ids`, kept apart).

`hero`: gap = first PoC date − `datePublished`, in days, grouped by CVE
publication year; **negative gaps are kept** (the KEV-latency rule — a
PoC predating the record is real signal: advisories shipping with
exploits, which is why early p25 values run to hundreds of negative
days). **Retroactively assigned records are left out** (since
2026-12-01): `metrics.is_retroactive_record` is true when the id's
`dateReserved` is two or more calendar years after the year the id
carries, e.g. the CVEs VulnCheck assigns to old Exploit-DB entries. They
stay in `matched_cves` and are counted in `retroactive_cves`, which is
optional for older editions; when present it is at most `matched_cves`
and the charted `n` sum to at most `matched_cves - retroactive_cves`
(enforced). The arming series leaves them out too. A year plots only with
`min_n` (production 10) matched CVEs. `matched_cves + unmatched_cves ==
dated_cves` (enforced); the headline never leans on the partial current
year and prefers a ten-year-lookback baseline. Honesty, owned in the
copy: public exploit code one archive dates is a lower bound on tooling;
the cohort is self-selected (a few percent of records ever match); recent
years are right-censored.

`kev_preempt`: a KEV entry is *preempted* when its first PoC date
**strictly** predates `dateAdded` (same-day does not count). Denominator
= entries with a dated PoC; entries without one say nothing about the
race and are excluded rather than counted either way. The 2021-22
seeding era (`dateAdded` before `kev_metrics.LAUNCH_CUTOFF`, the KEV
Latency cutoff) is reported in `seeding`, kept out of the headline
`trend` block; per-year rows plot all eras (seeding years render muted
on the site) with the `min_n` gate on `with_poc_date`.

`coverage`: for the latest complete calendar year (`window_year`),
per-CVSS-bucket share of published records referenced by ANY source
(dated or not). Buckets follow the Score-vs-Reality `CVSS_BUCKETS`
order; a bucket below `min_n` records is withheld; `unscored` records
get their own block rather than being hidden. Retroactively assigned
records leave every bucket's numerator and denominator
(`retroactive_excluded` counts them, optional for older editions).
`with_poc <= total` per row (enforced). `catalog` is the audit block: per-source totals,
extraction counts (`with_cve <= entries/modules`, `dated_cves <= cves`),
the three-source union, and the corpus join coverage;
`catalog.dated_cves == hero.matched.dated_cves` (same join, enforced).
No pace projection and no committed history: every number rebuilds from
tonight's fetched corpora. Validator: `pipeline/poc_contracts.py`
abuse.ch's Feodo Tracker publishes the live blocklist of botnet
command-and-control servers — only the current picture, never a series.
This module makes CyberMon the series. Source:
`feodotracker.abuse.ch/downloads/ipblocklist.json` (public endpoint, no
auth-key — verified 2026-07-21; the authenticated-platform terms cover
abuse.ch's query APIs, not these blocklist downloads, and the blocklist
page's own Terms of Services put the datasets under CC0). Fields read:
`ip_address`+`port` (dedup key only — never emitted), `status`
(`online` = answered like a botnet C2 on the tracker's last probe /
`offline`; any other value is a broken fetch), `malware` (family),
`first_seen` (date part; the age chart), `country`, `as_name`. The
tracker only lists an address after it responded with a valid botnet C2
response, which keeps its false-positive rate low.

**Committed history (under `site/data/history/`):**

* `botnet_c2.csv` — append-only daily counts, long format (columns
  `date,family,online,listed`): one row per malware family with at least
  one listed C2 that day, PLUS one `_total` row per day, always present —
  an empty-blocklist day records `_total,0,0`, because the zero IS the
  weather. Family rows must sum to the day's `_total` row. A same-day
  re-run replaces that day's block. Like `nvd_backlog.csv`, this is an
  **original dataset accumulated by this project and it CANNOT be
  regenerated** (the weekly `data-backup-*` tags cover it). There is no
  separate state file — counts are absolute snapshots, so the CSV is the
  whole memory. Written by `__main__.run()` **only after every output
  validates**, via `pipeline.botnet_metrics.persist`.

**Guard rule (documented choice, the inverse of the roster's):** there is
NO count-collapse guard — single-digit and zero counts are normal for
this source (the tracker's FAQ credits its empty stretches to the Emotet
2021 and Operation Endgame 2024 takedowns), and refusing a collapse would
censor exactly the takedown cliffs the module exists to record. The
broken-fetch guard is structural instead, in `pipeline/fetch_feodo.py`: a
non-array document, a malformed entry, an unrecognized `status` or an
unparseable `first_seen` raises; transient HTTP failures exhaust a
bounded retry (3 attempts) and then raise; a failed run appends nothing.

`c2_weather` (hero): the per-day series from the committed CSV — dates
sorted unique; `families` = the sorted union over the whole record (a
family that vanished stays in the union; the `_total` sentinel never
appears); each point's `online`/`listed` maps cover the same families
(`listed >= 1` for a family present that day, `online <= listed`) and sum
to `online_total`/`listed_total`; `first_observed == series[0].date`;
`current_*` mirror the last point. Launch-thin by design: the record
starts at first deploy, and the page note says so, data-driven.
`c2_today` (real from day one): tonight's snapshot only.
`families` `[{label, listed, online}]` sorted by `listed` desc (ties label
asc); `countries`/`asns` are `[{label, n}]` clean partitions of the
listed set, sorted `n` desc (ties label asc), empty exactly when
`listed_total == 0` (the honest empty). Totals cross-check the last
series point. `c2_age` (real from day one): whole days from each listed
server's `first_seen` to the snapshot date (future stamps clamp to 0),
fixed buckets exactly `under 30 days / 30–90 days / 90 days – 1 year /
1–2 years / over 2 years` summing to `n == listed_total`;
`median_age_days` (rounded) and `oldest_age_days` are null exactly when
the snapshot is empty. `catalog`: tonight's size/online/families (sorted;
subset story of the union) plus the record's `first_date`/`last_date`/
`days_observed`.

**Red line (enforced by the validator):** the emitted object may contain
NO per-server data — no `ip_address`/`hostname`/`ip`/`port` key anywhere,
and no string value shaped like an IPv4 address. The module renders the
weather, never the blocklist. Validator: `pipeline/botnet_contracts.py`
(registered into `pipeline/contracts.py`'s dispatch).

## site/data/ai_alibi.json  (The AI Alibi module, all 3 charts)

```json
{
  "generated_at": "...",
  "eras": [{"id": "chatgpt", "label": "ChatGPT", "date": "2022-11-30",
            "caption": "...", "cut_year": 2021, "default": true}],
  "milestones": [{"date": "2024-11", "plot_date": "2024-11-15",
                  "precision": "month", "kind": "defensive",
                  "label": "...", "note": "...", "source": "https://..."}],
  "clock": {
    "source_file": "time_to_poc.json", "first_year": 1999, "last_year": 2025,
    "metrics": [{"id": "poc_gap", "label": "...", "unit": "days",
                 "faster": "down",
                 "years": [{"year": 1999, "value": -800.0, "n": 109}]}]
  },
  "banked": {
    "window_years": 5, "inflection_threshold_pct": 10.0,
    "metrics": [{"id": "poc_gap", "label": "...", "unit": "days",
                 "faster": "down",
                 "eras": [{"era": "chatgpt", "cut_year": 2021,
                           "early": {"value": -224.2, "years": 5, "n": 2109},
                           "pre": {"value": -1.0, "years": 5, "n": 1543},
                           "post": {"value": -1.2, "years": 4, "n": 1464},
                           "era_shift": -0.2, "pct_banked": 100.1,
                           "shift_share_pct": 0.1,
                           "verdict": "no_inflection"}]}]
  },
  "attention": {
    "available": true, "window_months": 60, "clock_unit": "days",
    "terms": [{"id": "agentic_ai", "label": "Agentic AI",
               "months": [{"month": "2021-09", "index": 0.0, "sources": 4}]}],
    "clock": [{"year": 2021, "value": 1.0}],
    "headline": {"term_id": "agentic_ai", "label": "Agentic AI",
                 "index_first": 0.0, "index_last": 53.4,
                 "month_first": "2021-09", "month_last": "2026-07",
                 "clock_min": -12.0, "clock_max": 4.0, "clock_mean": -0.8,
                 "clock_year_first": 2021, "clock_year_last": 2025}
  },
  "headline": {"era": "chatgpt", "era_label": "ChatGPT", "cut_year": 2021,
               "verdict": "no_inflection", "pct_banked": 100.1,
               "pre": -1.0, "post": -1.2, "milestones": 10,
               "no_uplift_reports": 2, "cells": 9, "judged": 6,
               "accelerated": 0, "decelerated": 3, "no_inflection": 3,
               "pct_accelerated": 0.0}
}
```

**No fetch, and no recomputation.** Every number is lifted from payloads
other stages built and validated in the same run — the clock from
`time_to_poc.json` (module 19), the attention lanes from
`market_hype.json` (module 02). Lifting rather than recomputing is the
point: it is structurally impossible for this page to disagree with the
module it quotes. The only new input is `pipeline/ai_timeline_data.py`, a
small hand-committed milestone table (the `cwe_top25_data.py` precedent)
where every row carries a source URL.

`eras`: the three candidate "the AI era started here" cutoffs, offered as
a chart control rather than picked for the reader. **`cut_year` and
`post_start_year` are derived and re-derived by the validator** —
`cut_year` must be exactly the last calendar year ending entirely BEFORE
the era date (the pre window's last year) and `post_start_year` the first
calendar year beginning entirely AFTER it (the post window's first year;
a January-1 cutoff starts its own year), so the year containing a cutoff
is charted but counts for neither side of the arithmetic. Before
2026-09-20 the post window mistakenly began at `cut_year + 1`, i.e. WITH
the straddling year; `post_start_year` is optional on editions written
before the fix and every era block repeats it. Chronological, exactly one
`default`.

`milestones`: chronological by `plot_date`, which is itself **derived and
re-checked** — day-precision rows plot on their own date, month-precision
rows at mid-month (`YYYY-MM-15`), so a hand-edit to the committed table
can never silently move a marker. `kind` is one of `capability`,
`no_uplift`, `offensive`, `defensive`, `research`; the `no_uplift` rows
carry the argument (two vendor threat-intel shops looked specifically for
offensive capability uplift and reported finding none). Every row needs an
`https://` source: the on-page timeline rail is the module's audit trail,
and an unsourced marker would make it decoration.

`clock`: three speed metrics from ONE matched cohort, so they share a
denominator and a caveat set — the median publication-to-first-public-PoC
gap (`days`, faster is `down`), the share armed within a week, and the
share whose exploit code predates the record (both `percent`, faster is
`up`). All three must span the same years; a mismatch means the builder
dropped rows from one. KEV latency is deliberately absent — its series is
quarantined to start in 2023, which leaves two of the three cutoffs with
no pre-cutoff years, and a metric
whose history begins inside the era under test cannot test it. The
generation year is dropped entirely rather than marked partial: this
module's subject is where a series bends, and a half-finished year is a
fake bend at the right-hand edge.

`banked` (the inflection test): three levels per metric per era, each a
`window_years`-year **mean of complete years**, never a single-year
endpoint — the 1999 cohort is 109 CVEs at a -800-day median, and anchoring
a ratio there is exactly the cherry-pick the module exists to refute.
`pct_banked` is the share of total travel (early to post) already
travelled by the pre-era level; **values above 100 are legal and
meaningful** (the pre-era level had gone further than the era ever did),
and it is `null` when total travel is under the unit's floor
(`MIN_TRAVEL`) rather than dividing by noise. `shift_share_pct` is the
same movement signed so that **positive means toward faster
exploitation** — that sign is computed once in the pipeline precisely so
no chart file has to know that a falling gap and a rising within-a-week
share both mean "faster".

`verdict` is `no_inflection` when the era moved the level by less than
`inflection_threshold_pct` of total travel, `accelerated`/`decelerated`
otherwise, and `insufficient` when a level is missing or the era has fewer
than `ai_metrics.MIN_POST_YEARS` (2) complete SETTLED years behind it —
one year is not an era, the 2025 cohort alone swings the gap median by
double digits, and a `provisional` like-for-like year (still being
indexed) does not count toward the minimum, though the level still
reports it. The validator enforces that arithmetic both ways: `insufficient`
is the ONLY verdict allowed to carry a missing level or a thin
post-window, an unjudged cell may carry no share at all, `era_shift` must
equal `post - pre`, and `shift_share_pct`'s sign may never contradict the
verdict that names that direction in words.

`like_for_like`: the fixed-window clock, lifted from `time_to_poc`'s
`arming` section. Kept OUT of `clock.metrics` on purpose — those three
share one cohort and one span and the contract enforces it, while this
is a different instrument on a different span: it starts later (the
window needs a populated cohort) and ends LATER, because a like-for-like
statistic can measure a part-finished year the raw series cannot.
Structuring that difference rather than hiding it is what stops a reader
treating four numbers as four equal numbers. Values are bounded by
`horizon_days` in both directions, re-checked by the validator. An empty
series is a legal degraded state (a thin fixture corpus, or a
`time_to_poc` payload predating the section); the board then falls back
to the raw metrics.

In `banked.metrics`, the like-for-like metric carries `primary: true`
and MUST lead the list — the page presents it as the strongest evidence
and reads order as rank, so the contract rejects a board that buries it.
At most one metric may be primary, and if a like-for-like series exists
then one must be.

**Editorial knob:** `INFLECTION_THRESHOLD_PCT` in `pipeline/ai_metrics.py`
(10.0) is the one tuned number in this module. It is set generous to the
AI-caused thesis on purpose — a real acceleration is easy to clear at 10%,
and the finding still comes back flat. Changing it changes what the page
claims, so re-run `pipeline/tests/test_claims_ai.py` after you do.

`attention` may carry `"stale": true` (boolean, only when `available`)
when the market payload it reads was itself carried forward under
`--skip-market`; the page renders the lanes as carried forward.
`attention`: the curated `ai_security` and `agentic_ai` terms selected
from module 02's reviewable watchlist (never invented here). A term's
monthly `index` is the mean of its per-source indexes over the sources
that have one that month — module 02 already normalizes each lane to its
own peak, so that mean is a mean of comparable 0-100 series and a
late-starting lane is not penalised for the gap; `sources` travels with
every point. `available: false` is the honest degraded state when the
market upstream did not land, and it must then carry no terms — that costs
this module one section, never the page. `attention.clock` is, since
2026-09-21, the like-for-like series over SETTLED years only (the one
measure built to be comparable across years; a cohort still being indexed
cannot draw a swing here), named in `clock_metric` as
`poc_like_for_like`; an edition without an arming section falls back to
the raw gap median (`poc_gap`), and editions before the key carry the raw
median. In `banked`, the post level of every metric is likewise a mean
over settled post-cutoff years only (provisional like-for-like rows drop
out of the level, not just the eligibility count).

**Never emitted:** `ai_timeline_data.EXTERNAL_CONTEXT` — widely cited
vendor figures (Mandiant's 63-to-5-day time-to-exploit series, the DBIR's
edge-device share, RAND's exploit-development median) that point the other
way but come from private incident corpora and **cannot be reproduced from
this pipeline**. They live in the repo as attributed prose with the reason
they are not plotted, the contract has no field for them, and a unit test
asserts they never reach the payload. The charts stay 100%
CyberMon-computed. Validator: `pipeline/ai_contracts.py` (registered into
`pipeline/contracts.py`'s dispatch).

## site/data/ai_credits.json  (AI Credits module, all 7 charts)

Which CVE records say, in their own `credits` field, that an AI system or an
AI lab found the bug. No fetch: `ai_credits_metrics.CreditCollector` is a
second observer on the shared corpus pass, joined to the night's KEV ids,
public-exploit ids (`poc.all_ids`, module 19's three corpora) and EPSS
percentiles.
Every credit string is matched against the committed registry in
`pipeline/ai_credits_data.py`; a match carries a **tier** — `system` (the
credit names a model, agent or self-described AI scanner), `org` (it names
the lab or vendor only, as somebody's employer) or `fix` (the name appears
only under a CVE-schema credit role that is not about finding the bug:
remediation developer / reviewer / verifier, coordinator, sponsor). The
strongest tier across a record's credit lines wins, `system > org > fix`.
**The module measures attribution**: a match says what the record credits,
never how the bug was found.

```json
{
  "generated_at": "2026-09-20T15:06:24Z",
  "kinds": {
    "llm": {
      "headline": {"cves": 216, "this_year": 2026, "cves_this_year": 199,
                   "finders": 4, "first_month": "2025-07"},
      "lanes": ["anthropic", "openai", "google", "other_llm"],
      "months": [{"month": "2025-07", "anthropic": 0, "openai": 0,
                  "google": 1, "other_llm": 0, "total": 1}],
      "severity": {"critical": 30, "high": 103, "medium": 74, "low": 9,
                   "unscored": 0},
      "funnel": {"credited": 216, "scored": 216, "high_or_critical": 133,
                 "high_or_critical_pct": 61.6, "poc": 1, "poc_pct": 0.5,
                 "kev": 0, "kev_pct": 0.0},
      "kev_cves": []
    },
    "vendor": {"…": "same shape; lanes = [\"vendor\"]"}
  },
  "baseline": {"from_month": "2025-03", "credited": 47831, "scored": 47770,
               "high_or_critical": 20444, "high_or_critical_pct": 42.8,
               "poc": 748, "poc_pct": 1.6, "kev": 62, "kev_pct": 0.1,
               "severity": {"…": "as above"}},
  "profile": {
    "llm": {"n": 216, "median_cvss": 7.5, "median_epss_pctile": 22.7,
            "epss_scored": 216, "poc_pct": 0.5, "kev_pct": 0.0,
            "memory_pct": 38.0, "cna_scored_pct": 69.4,
            "top_cwe": {"cwe": "CWE-416", "n": 23, "pct": 10.6}},
    "vendor": {"…": "same shape"}, "baseline": {"…": "same shape"}
  },
  "weaknesses": {"families": [
    {"key": "memory", "label": "Memory safety",
     "llm": {"n": 82, "pct": 38.0}, "vendor": {"n": 114, "pct": 22.6},
     "baseline": {"n": 4778, "pct": 10.0}}
  ]},
  "targets": {
    "llm": {"cves": 216, "named": 216, "distinct": 44, "top_share_n": 5,
            "top_share_pct": 56.5,
            "projects": [{"label": "MISP", "n": 40, "pct": 18.5}]},
    "vendor": {"…": "same shape"}
  },
  "coverage": [{"year": 2018, "published": 16510, "with_credits": 174,
                "pct": 1.1}],
  "board": [{"key": "aisle", "label": "AISLE", "group": "vendor",
             "kind": "vendor", "cves": 216, "counted": 216, "system": 45,
             "org": 171, "severity": {"…": "sums to counted"}, "kev": 0,
             "first_month": "2025-09", "last_month": "2026-09",
             "top_cnas": [{"cna": "redhat", "n": 76}]}],
  "claims": [{"finder": "openai", "label": "OpenAI (Codex / GPT)",
              "kind": "llm", "value": 14, "qualifier": "",
              "unit": "CVEs assigned", "unit_kind": "cves",
              "date": "2026-03-06", "live": false, "source": "https://…",
              "note": "…", "credited": 13}]
}
```

**The counting rule (the module's one editorial knob,
`counts_toward_headline`, decided 2026-09-20).** Every match is *recorded*
on the board (`cves = system + org + fix`); what the page may *call* AI-credited —
headlines, lanes, severity, funnels, the board ranking and its `top_cnas`
(counted credits only since 2026-09-23; before, fix-role records leaked in) — is `counted`:
LLM labs count at the `system` tier only, vendors at `system` or `org`,
nobody at `fix`. The two kinds are never summed; a CVE crediting both appears once in each. Re-run
`test_claims_credits.py` after changing the rule.

**Severity** is `CveFacts.effective_score` (newest CVSS family, CNA first,
ADP fallback) in the site's usual buckets, `unscored` kept visible.
**`baseline`** is the same funnel over *every* credit-carrying published CVE
from the earliest kind's `first_month` — the like-for-like denominator for
the high-or-critical and KEV shares. **`coverage`** is the floor caveat:
published records with a non-empty `credits` list over all published
records, per publication year from 2018.

**The funnel's stages are all shares of `credited`** (including
`high_or_critical_pct` — it was a share of `scored` until 2026-09-20) **and
are not nested.** `poc` counts
CVEs referenced by Exploit-DB, a Metasploit module or a Nuclei template
(`PocData.all_ids`); a medium-severity CVE can carry exploit code, so `poc`
is not a subset of `high_or_critical`. The corpora lag publication, so the
share drifts upward for every population as a cohort ages.

**`profile`** has exactly the keys `llm`, `vendor`, `baseline`, in that
order, each over the same population as that funnel (`n ==
funnel.credited`; `poc_pct` / `kev_pct` must equal the funnel's).
`recent_pct` is the share published in the last `recent_days` (90) before
the edition — the exploit-corpus and KEV rows accumulate with age, and the
AI-credited cohorts are far younger than the baseline, so the page shows
it. `median_cvss` and `median_epss_pctile` (0–100, FIRST's published
percentile) are `null` on an empty population; `epss_scored` says how many
records EPSS had a row for. `cna_scored_pct` is the share whose CVSS score
came from the assigning CNA rather than an ADP. `top_cwe` is the commonest
first-listed CWE id, `null` when no record lists one.

**`weaknesses.families`** lists every key of
`ai_credits_data.WEAKNESS_KEYS` in registry order — six committed families
by exact CWE id (flat lists, not MITRE's view hierarchy), then `other` and
`none` — so each population's counts add back up to its size (the contract
checks). Shares, because the populations differ by two orders of magnitude.

**`targets`** ranks, per kind, the first `affected[]` entry of each record
as `"vendor / product"` — placeholders (`n/a`, `unknown`) dropped, a vendor
the product name already starts with folded away, spellings folded
case-insensitively with the commonest casing as the label. It is the CNA's
framing: a distro CNA lists its distro, not the upstream project. `named`
is the CVEs naming any product and is the denominator of every `pct` and of
`top_share_pct` (the top `top_share_n` = 5); `projects` lists the top 10.
Product names are project identifiers, not credit text; the contract still
refuses a label containing `@`.

**`claims` are quoted, not measured** — committed in
`ai_credits_data.CLAIMS` with the finder's wording, date, first-party
source and a `unit_kind` (`cves` | `advisories` | `vulnerabilities` |
`submissions`). The page draws a claim to the measured scale only when
`unit_kind == "cves"`. `credited` repeats the board's `counted` for that
finder (0 when the finder never appears) so claim and measurement sit in
one row. `live: true` marks an undated running counter, dated by the day
it was read.

**Privacy red line:** credit strings carry personal names and e-mail
addresses; nothing from the raw string is emitted or kept past
classification (unit-tested). The payload holds registry labels, counts,
months, CNA short names and KEV-listed CVE ids only.

A record post-dated past the edition month is dropped whole, so lanes,
severity and board cannot disagree. A kind with nothing counted has
`headline: null`, empty `months` and a zero funnel; `baseline`, `profile`,
`weaknesses` and `targets` are null together, and only when both kinds are
empty. The contract pins the arithmetic: funnel ==
severity cut, `kev_cves` length == `funnel.kev`, gap-free months, board
rows and claims must resolve to registry finders, a board row's severity
sums to its `counted`. Validator: `pipeline/ai_credits_contracts.py`
(registered into `pipeline/contracts.py`'s dispatch).

## site/data/ai_credits_ledger.json  (AI Credits — the record-level audit trail)

One row per published CVE that names a registry entity, so every number in
`ai_credits.json` can be recomputed and challenged record by record.

```json
{
  "generated_at": "2026-09-20T17:02:11Z",
  "rows": [
    {"cve": "CVE-2024-9143", "published": "2024-10-16", "cna": "openssl",
     "counts_for": ["llm"],
     "matches": [{"finder": "google", "tier": "system",
                  "roles": ["finder"]}]}
  ]
}
```

`matches[].finder` is a registry key, `tier` one of `system | org | fix`,
`roles` the CVE-schema credit `type`s the name was seen under
(`"unspecified"` when the record gives none). `counts_for` lists the kinds
the row counts toward and must follow from its matches under
`counts_toward_headline` (the contract recomputes it); it is empty for a
lab named without its model and for a fix-only credit. Rows are sorted by
`published`, then `cve`, and CVE ids are unique. **No credit text**: the
contract rejects any key beyond these five, so a raw credit string — which
carries personal names and addresses — has nowhere to live. Validator:
`pipeline/ai_credits_contracts.py`.

## site/data/sec_incidents.json  (Incident Clock module, all 3 charts)

SEC Form 8-K cybersecurity-incident filings, re-read nightly from EDGAR
full-text search (`efts.sec.gov/LATEST/search-index`) over the whole window
from the Item 1.05 effective date (2023-12-18) to the edition date.
Stateless: no history file, no cache. Fetcher
`pipeline/fetch_sec_incidents.py`, builder `pipeline/sec_incidents_metrics.py`,
validator `pipeline/sec_incidents_contracts.py`.

**Measurement definition** (the two queries; the edition carries them in
`definitions` and the page's methodology prints them from there):

| id | `q` | `forms` | a filing counts when |
|---|---|---|---|
| `item_105` | `"Item 1.05"` | `8-K` | EDGAR's item list for it contains `1.05` (8-K = original, 8-K/A = amendment; the `8-K` filter matches the root form, so it returns both — a comma list `8-K,8-K/A` returns the amendments only) |
| `item_801` | `"cybersecurity incident"` | `8-K` | item list contains `8.01` and not `1.05`, the phrase hit the primary 8-K document (not only an exhibit), and the accession number is not already an Item 1.05 filing |

Requests add `dateRange=custom&startdt=..&enddt=..` (one calendar month per
window, halved down to a single day whenever `hits.total` reaches the
10,000-hit Elasticsearch cap or reports `relation != "eq"`) and `from=<offset>`
to page. **Assumed response shape — not yet observed from the pipeline's
own network (the build sandbox could not reach efts.sec.gov):**
`hits.total.{value,relation}`; `hits.hits[]` with `_id = "<adsh>:<file>"` and
`_source.{adsh, ciks[], display_names[], file_date, form, file_type, items[]}`.
One hit per document → filings are de-duplicated by accession number
(`_source.adsh`, else the `_id` prefix). A hit without accession number,
filing date, form or CIK is dropped and counted; more than half dropped
raises. A missing `items` list falls back to the phrase match
(`diagnostics.phrase_fallback_*`); a missing `file_type` leaves "primary
document" unknown, which the 8.01 rule accepts.

Two legal editions:

```json
{
  "generated_at": "2026-09-22T02:50:21Z",
  "status": "empty",
  "status_reason": "not_fetched",
  "window": {"start": "2023-12-18", "end": "2026-09-22"},
  "definitions": {"item_105": {"q": "\"Item 1.05\"", "forms": "8-K", "item": "1.05"},
                  "item_801": {"q": "\"cybersecurity incident\"", "forms": "8-K", "item": "8.01"}},
  "monthly": [], "quarterly": [], "totals": null, "amendment_lag": null, "recent": []
}
```

`status: "empty"` is the edition before the first successful fetch (and
what a failed fetch re-emits while no counted edition exists): no series,
no receipts, and `totals` / `amendment_lag` **null, never zeros** — nothing
was counted. `status_reason` is `not_fetched` or `fetch_failed`. The page
renders "no edition yet — the first nightly fills this page" cards.

```json
{
  "generated_at": "...", "status": "ok", "window": {...}, "definitions": {...},
  "monthly": [{"month": "2023-12", "originals": 0, "amendments": 0,
               "voluntary": 0, "partial": true}, ...],
  "quarterly": [{"quarter": "2023-Q4", "originals": 0, "amendments": 0,
                 "voluntary": 0, "partial": true}, ...],
  "totals": {"originals": 7, "amendments": 4, "voluntary": 3,
             "companies_105": 6, "companies_801": 3, "latest_105": "2025-08-08"},
  "amendment_lag": {"originals": 7, "amended": 2, "matched_amendments": 3,
                    "unmatched_amendments": 1, "median_days": 120.5,
                    "max_days": 201,
                    "buckets": [{"label": "0–7 days", "n": 0}, ...]},
  "recent": [{"date": "2024-11-20", "form": "8-K/A", "company": "...",
              "ticker": "...", "cik": "1234567", "adsh": "0001234567-24-000009",
              "url": "https://www.sec.gov/Archives/edgar/data/1234567/000123456724000009/0001234567-24-000009-index.htm",
              "original_date": "2024-05-03", "lag_days": 201}, ...],
  "diagnostics": {"hits_105": 14, "hits_801": 6, "filings_105": 12,
                  "filings_801": 6, "dropped_105": 1, "dropped_801": 0,
                  "phrase_fallback_105": 1, "phrase_fallback_801": 0,
                  "requests": 70}
}
```

(numbers above are from the synthetic test fixture, not EDGAR.) Months are
contiguous from `2023-12` through the edition month, by **filing date**
(never the incident date); only the first (from the 18th) and the edition
month/quarter are `partial`. `originals` = Item 1.05 8-Ks, `amendments` =
Item 1.05 8-K/As, `voluntary` = Item 8.01 cyber 8-Ks. Quarterly rows are
exact sums of their months; `totals` equal the series sums; companies are
distinct primary CIKs (`companies_105` counts the filers of originals only). Amendment lag: each amendment is matched to the same
CIK's latest Item 1.05 original filed on or before it; `amended` counts
originals with a matched amendment and the buckets (fixed labels
`0–7 days, 8–30 days, 31–90 days, 91–180 days, 181–365 days, over a year`)
partition their FIRST-amendment lags; `matched + unmatched = amendments`;
`median_days` (1 decimal) / `max_days` are null when nothing was amended.
`recent`: up to 25 newest Item 1.05 filings, newest first by
`(date, adsh)`, unique accession numbers, `url` exactly the EDGAR index link
for `cik` + `adsh`, `lag_days`/`original_date` only on matched amendments.
`diagnostics` is informational (not contracted).

`meta.sources.sec_incidents`: `{fetched_at, filings_105, amendments_105,
filings_801}` for a fetched edition (plus `stale: true` when carried
forward on an EDGAR outage — only a counted `status: "ok"` edition is ever
carried; the footer then shows "(carried forward)"), or exactly
`{"status": "empty"}` — no `fetched_at`, because nothing was fetched.

## site/data/advisory_gap.json  (Advisory Gap module, all 3 charts)

```json
{
  "generated_at": "...",
  "as_of": "2026-09-22",
  "ecosystems_read": ["GitHub Actions", "Go", "Hex", "..."],
  "young_days": 90, "young_since": "2026-06-24", "min_n": 50,
  "catalog": {"advisories": 34677, "with_cve": 31773, "without_cve": 2904,
              "without_cve_young": 222, "without_cve_pct": 8.4,
              "withdrawn_excluded": 1092, "not_reviewed": 0,
              "multi_ecosystem": 298, "first_year": 2017, "last_year": 2026},
  "years": [{"year": 2017, "total": 217, "with_cve": 217, "without_cve": 0,
             "without_cve_young": 0, "without_cve_pct": 0.0,
             "partial": false}],
  "ecosystems": [{"ecosystem": "npm", "total": 7086, "with_cve": 6018,
                  "without_cve": 1068, "without_cve_young": 56,
                  "without_cve_pct": 15.1,
                  "years": [{"year": 2017, "total": 0, "...": 0}]}],
  "severity": [{"level": "CRITICAL", "with_cve": 3933, "without_cve": 643,
                "with_cve_pct": 12.4, "without_cve_pct": 22.1}],
  "cve_lag": {"n": 26826, "later_30d": 201, "later_90d": 113,
              "later_365d": 31}
}
```

Source: OSV.dev per-ecosystem exports, records whose id starts `GHSA-`,
merged by id across the twelve exports (an advisory affecting several
ecosystems sits in several). Only live (not withdrawn) records carrying
`database_specific.github_reviewed: true` are counted; `not_reviewed`
counts live records without the flag (0 at launch — OSV mirrors reviewed
advisories only). "With a CVE" = OSV lists a `CVE-` alias. `year` is the
advisory's `published` year (GitHub's publication). `partial` marks the
`as_of` year (never `generated_at`, so a carried-forward edition stays
valid across New Year). `without_cve_young` = no-CVE advisories published
on or after `young_since` (`as_of` − `young_days`) — provisional, a CVE can
be added later. Ecosystem rows count an advisory once per affected
ecosystem, so their totals can exceed `catalog.advisories` only through
`multi_ecosystem` ids; `without_cve_pct` is null below `min_n`.
`severity` lists exactly CRITICAL, HIGH, MODERATE, LOW, UNRATED (GitHub's
rating; percentages are of the with-CVE / without-CVE totals). `cve_lag`:
of the CVE-aliased advisories with an `nvd_published_at`, how many saw it
more than 30 / 90 / 365 days after the advisory (non-increasing).
An empty edition (zero advisories, empty `years` and `ecosystems`) is legal.
Validator: `pipeline/osv_contracts.py`.

## site/data/registry_malware.json  (Registry Malware module, all 3 charts)

```json
{
  "generated_at": "...",
  "as_of": "2026-09-22",
  "ecosystems_read": ["Go", "Maven", "NuGet", "..."],
  "catalog": {"reports": 238022, "withdrawn": 356, "withdrawn_pct": 0.1,
              "ecosystems": 9, "first_month": "2021-11",
              "last_month": "2026-09", "peak_month": "2025-11",
              "peak_reports": 142256, "peak_share_pct": 59.8,
              "median_month": 1129, "median_window": ["2024-09", "2026-08"],
              "this_year": 16407},
  "ecosystems": [{"ecosystem": "npm", "reports": 221790, "withdrawn": 331,
                  "withdrawn_pct": 0.1}],
  "months": [{"month": "2021-11", "total": 1, "withdrawn": 0,
              "by_ecosystem": {"npm": 1}, "partial": false}],
  "years": [{"year": 2021, "total": 5, "withdrawn": 0,
             "by_ecosystem": {"npm": 5}, "partial": false}],
  "bursts": [{"month": "2025-11", "reports": 142256, "share_pct": 59.8,
              "top_source": "amazon-inspector",
              "top_source_reports": 142153, "top_ecosystem": "npm"}],
  "sources": [{"source": "amazon-inspector", "reports": 153450}]
}
```

Source: the same exports, records whose id starts `MAL-` (OpenSSF
malicious-packages). A report counts once, in the export of the one
ecosystem it names (a `VSCode:<registry>` suffix is folded to `VSCode`),
in the month of its `published` date — when it entered the feed. Withdrawn
reports are in every total and counted separately. `months` run
consecutively from the first report to the `as_of` month (gap-filled
zeros); `partial` marks the `as_of` month / year. `median_month` is the
median over the last 24 complete months (`median_window`). `bursts` are the
three largest months; `top_source` is the contributor credited most often
in that month (`unattributed` for reports with no origins block).
`sources` credits a report to every contributor it names, so it sums to at
least `reports`. Every partition (months, years, ecosystems, by_ecosystem
maps) must add up to the catalog. Validator: `pipeline/osv_contracts.py`.

`meta.json` carries `sources.osv`: `{fetched_at, ghsa_advisories,
mal_reports, ecosystems, downloaded, not_modified}` (downloaded +
not_modified = ecosystems — the conditional-GET accounting), marked
`"stale": true` when an OSV outage carried both modules forward.

## site/field/field.json + cves.<sha256>.bin.gz  (The Field instrument — NOT under site/data)

Built only with `--field-out`; validated by `pipeline/field_contracts.py`;
gitignored and shipped inside the Pages artifact (see README, "The Field").

`field.json`:

| key | type | rule |
|---|---|---|
| `generated_at` | ISO-8601 UTC | run stamp |
| `layout.version` | int | 4; the page requires exact-bucket v4 data |
| `layout.record_bytes` | int | 24 for v4 |
| `layout.epoch` | date | `1999-01-01`; every day field counts from here |
| `layout.no_score` / `layout.no_epss` | int | sentinels 255 / 65535 |
| `layout.status_codes` | list[8] | NVD vulnStatus names, index = flag bits 3-5 |
| `bin` | str | `cves.<sha256>.bin.gz`, content-addressed compressed stream |
| `sha256` | str | SHA-256 of the compressed binary; verified by loader and deployment |
| `sample` | bool | true for fixture outputs; rejected by deployment |
| `n` | int ≥ 1 | records placed (PUBLISHED, dated on/after epoch) |
| `first_day`, `last_day` | int | day range of the placed records |
| `counts.kev/poc/poc_dated/scored/epss` | int ≤ n | join tallies (`poc` = records with tracked public exploit code, `PocData.exploit_ids`; `poc_dated` = those with a dated Exploit-DB entry) |
| `cnas` | list | assignerShortName by descending volume (u16 index) |
| `vendors` | list | `["other", …]`, all first non-placeholder affected vendor names (u16 index); fail if the dictionary exceeds 65,536 entries |
| `skipped.rejected`, `skipped.undated` | int | records not placed |
| `raw_bytes` | int | must equal `n × record_bytes` |
| `bin_bytes` | int | gzipped size |
| `window_days` | int ≥ 1 | the window of the two "changed lately" bits (30) |
| `counts.rescored`, `counts.crossed` | int ≤ n | records flagged rescored / crossed the 1% EPSS line within the window |
| `sources` | object | cvelist release, KEV version/count, EPSS model/date, NVD fetch stamp or null, PoC CVE count and dated count, `changed` (window, rescore-log rows read, crossings tracked) |

Record layout v4 (little-endian, 24 bytes; v4 adds an exact EPSS bucket
at previously reserved byte 23; the page requires v4): u16 ID year · u32 ID sequence ·
u16 datePublished day · u8 score×10 · u8 CVSS family (0/2/3/4) · u16
EPSS×10000 · u16 CNA index · u16 CWE number · u16 vendor index · u16 KEV
dateAdded day (0 = not in KEV) · u16 earliest dated public exploit-code
day (0 = none dated; `PocData.first_poc_dates`, Exploit-DB only — the Time
to PoC join) · u8 flags (bit0 KEV, bit1 ransomware, bit2 public exploit
code — an Exploit-DB entry or Metasploit exploit module, never a Nuclei
template or scanner module — bits3-5 NVD status code, bit6
a CNA score added/raised/lowered within the window — from the committed
rescore log, so a lost cache never blanks it; bit7 EPSS crossed the 1% line
within the window — from the volatility state's rolling `recent_crossings`
map, a cache: a lost state costs the bit one window, never a log row) · u8
exact EPSS bucket (0 missing, 1 below 0.1%, 2 from 0.1% to below 1%,
3 from 1% to below 10%, 4 at least 10%). Buckets are computed from raw
probabilities before u16 display rounding, preserving parity with the
original severity/EPSS chart. Score precedence is
`CveFacts.effective_score` (newest family anywhere in the record, CNA before
ADP within a family). Rows are sorted by (ID year, sequence).

## site/data/cna_profiles.json  (CNA Concentration module, section 04 — CNA profile)

```json
{
  "generated_at": "...",
  "window": {"from": 2021, "to": 2025, "years": 5},
  "min_published": 100, "min_scored": 30,
  "metrics": ["score_median", "cwe_pct", "scored_pct", "affected_pct",
              "rejected_pct", "rescores", "kev_pct", "exploit_pct"],
  "score_bins": ["0.0-0.9", "1.0-1.9", "...", "9.0-10.0"],
  "all": {"cna_count": 428, "published": 162097, "scored": 100600,
          "score_bins": [34, 178, "..."], "score_median": 6.6},
  "rescore_log": {"first_observed": "2026-07-15",
                  "last_observed": "2026-11-05", "rescores": 158},
  "summary": {"cwe_pct": {"n": 107, "median": 91.6, "p25": 44.9,
                          "p75": 99.3, "min": 0.0, "max": 100.0}},
  "cnas": [
    {"cna": "mitre", "published": 31433, "rejected": 315,
     "counts": {"scored": 1758, "cwe": 787, "affected": 778, "kev": 144,
                "exploit": 652},
     "score_bins": [2, 3, "..."],
     "values": {"score_median": 6.8, "cwe_pct": 2.5, "rescores": 0},
     "ranks": {"score_median": 50, "cwe_pct": 98, "rescores": 20}}
  ]
}
```

Notes: built from the shared corpus pass (`Aggregator.cna_year_profile`
plus the per-CNA published, rejected and score tallies) and tonight's
merged rescore log; no fetch of its own, so no `meta.sources` block.
`window` = the last `years` COMPLETE calendar years before the edition
(`to` = edition year − 1; the partial current year never counts), by
original publication year. `cnas` = every assigner with at least
`min_published` published records in the window, sorted by `published`
descending (the first row is the page's default). `rejected` = records
in the window later marked REJECTED. `counts` are of the CNA's published
in-window records: `scored` (a CVSS base score in the CNA container),
`cwe` (a `cweId` in the CNA container), `affected` (usable affected-version
data in the CNA container — `metrics._has_usable_affected`), `kev`
(listed in CISA KEV), `exploit` (tracked public exploit code:
`PocData.exploit_ids`, Exploit-DB or a Metasploit exploit module). ADP
enrichment never counts. `score_bins` = the CNA-assigned newest-version
base scores in whole-point bands (10.0 in the last), summing to
`counts.scored`; `all.score_bins` pools every CNA's in-window scored
records. `values`: the five `*_pct` shares are `100 * count / published`;
`rejected_pct` = `100 * rejected / (published + rejected)`;
`score_median` = median of the CNA's scores, null below `min_scored`
scored records; `rescores` = `rescore` events (same-version CNA score
changes) on `history/rescore_log.csv` for that CNA, any record, since
`rescore_log.first_observed` — observation time, not publication time,
and not scaled by size. `ranks`: competition ranks over the listed CNAs
with a value, 1 = highest, ties share the best rank (1, 2, 2, 4); null
exactly when the value is null. `summary[metric]`: `n` ranked CNAs and
the spread of their values (`median` is the median CNA; quartiles use
the inclusive method), all null when `n` is 0. No year-keyed series, so
the January tiny-year rehearsal leaves the file unchanged. Validator:
`pipeline/cna_profile_contracts.py`.

## site/data/support_windows.json  (Support Windows module, all 3 charts)

```json
{
  "generated_at": "...",
  "as_of": "2026-11-05",
  "upstream": {"generated_at": "2026-11-05T00:09:15+00:00",
               "schema_version": "1.2.1"},
  "provisional_open_pct": 20.0, "min_products": 50,
  "min_category_products": 5,
  "catalog": {"products": 489, "categories": 9, "lines": 9367,
              "ended": 6878, "scheduled": 1199, "open": 739,
              "ended_undated": 551, "unreleased": 0, "malformed": 0,
              "first_year": 1991, "last_year": 2026,
              "no_supported_line": 17, "newest_line_ended": 20},
  "panel": {"early": [2014, 2016], "late": [2022, 2024], "products": 195},
  "periods": {
    "all":   {"early": {"from": 2014, "to": 2016, "lines": 956,
                        "products": 238, "median_days": 1096,
                        "median_at_least": null},
              "late":  {"from": 2022, "to": 2024, "...": "..."},
              "change_pct": -42.4},
    "panel": {"early": {"...": "..."}, "late": {"...": "..."},
              "change_pct": -19.9}
  },
  "years": [{"year": 2024, "lines": 982, "products": 339,
             "median_days": 569, "median_at_least": null,
             "ended": 695, "scheduled": 191, "open": 89, "ended_undated": 7,
             "open_pct": 15.7, "panel_lines": 359, "panel_products": 139,
             "panel_median_days": 808, "panel_median_at_least": null,
             "partial": false, "provisional": false}],
  "phases": {"products": 168, "lines": 3206,
             "active_median_days": 548, "active_median_at_least": null,
             "security_median_days": 1092, "security_median_at_least": null,
             "gap_lines": 2373, "gap_median_days": 273,
             "zero_gap_lines": 621, "gap_unknown_lines": 833,
             "years": [{"year": 2024, "lines": 319, "products": 110,
                        "active_median_days": 420,
                        "active_median_at_least": null,
                        "security_median_days": 853,
                        "security_median_at_least": null,
                        "partial": false, "provisional": false}]},
  "categories": [{"category": "device", "products": 21, "lines": 1208,
                  "median_days": 2191, "median_at_least": null,
                  "open_pct": 24.0, "no_supported_line": 1,
                  "newest_line_ended": 2, "ended": 486, "scheduled": 343,
                  "open": 164, "ended_undated": 215}]
}
```

Source: endoflife.date's `api/v1/products/full` dump (MIT), one conditional
GET a night (`pipeline/fetch_eol.py`). A *line* is one release cycle; its
support window runs from `releaseDate` to `eolFrom` (the end of its last
standard support phase; paid extended support is not read). Each line is in
one state on `as_of`: `ended` (end date on or before `as_of`), `scheduled`
(announced end after `as_of`; counts with that date), `open` (no announced
end, still supported: right-censored at its age on `as_of`) or
`ended_undated` (marked ended, no date: in every count, in no median). The
date wins over the upstream `isEol` flag. Lines released after `as_of` are
`unreleased`: counted, never charted. Release cycles with unusable dates
are skipped and counted as `malformed` (more than 1% fails the fetch).

Every median is a weighted Kaplan–Meier estimate in whole days, with each
product counted once per cell (a product's k lines in a release year, or in
a category, weigh 1/k each). A median that is not reached is null and
`median_at_least` carries the longest time observed (a lower bound); the
two are never both set. `periods` pool the panel's two release-year
windows (weights stay per product-year); `panel` is the set of products
with a usable line released in both windows. `years` run contiguously from
the first year with `min_products` products to the `as_of` year; a year (or
its panel cell) below `min_products` publishes no median. `open_pct` is the
open share of a year's product weight; a year is `provisional` when it is
the `as_of` year (`partial`), thin, or `open_pct` exceeds
`provisional_open_pct`. `partial` marks the `as_of` year, never the
`generated_at` year, so an edition carried forward across New Year stays
valid. `phases` covers products whose lines carry an end of active support
(`eoasFrom`); the gap is `eolFrom − eoasFrom` on lines with both dates, a
product-weighted median (`gap_lines + gap_unknown_lines = lines`).
`categories` are endoflife.date's, sorted by median descending (nulls
last); a category below `min_category_products` publishes no median. A
product has `no_supported_line` when none of its released lines is
`scheduled` or `open`; `newest_line_ended` looks at the line with the latest
release date only. Category rows sum to the catalogue. Validator:
`pipeline/eol_contracts.py`.

`meta.json` carries `sources.eol`: `{fetched_at, products, lines,
not_modified}` (`not_modified` is true when the night's request answered
304 and the cached parse was reused), marked `"stale": true` when an
endoflife.date outage carried the module forward.

## site/data/ai_products.json  (AI Product CVEs module, all 4 charts)

```json
{
  "generated_at": "...",
  "classifier": {"version": 1, "reviewed": "2026-11-05", "rules": 276,
                 "products": 154},
  "categories": ["frameworks", "serving", "platforms", "apps"],
  "years": [{"year": 2025, "published": 48150, "named": 43604, "ai": 692,
             "by_category": {"frameworks": 109, "serving": 92,
                             "platforms": 97, "apps": 394},
             "top_product": {"label": "NVIDIA NeMo, Megatron and Merlin",
                             "n": 32}}],
  "window": {"from": 2023, "to": 2026, "years": 4,
             "weights": [{"year": 2023, "pct": 2.0}, {"year": 2026, "pct": 72.1}]},
  "cwe": {"n": 4392, "no_cwe": 11, "no_cwe_pct": 0.3,
          "baseline_no_cwe_pct": 10.3, "top_share_pct": 48.3,
          "top": [{"cwe": "CWE-22", "name": "Path traversal", "n": 360,
                   "pct": 8.2, "baseline_pct": 2.8}],
          "ai_specific": {"ids": ["CWE-1039", "CWE-1426", "CWE-1427"], "n": 3}},
  "exploited": {"n": 4392, "baseline_n": 204097,
                "kev": 11, "kev_pct": 0.3, "kev_baseline_pct": 0.3,
                "kev_expected": 12.2,
                "poc": 32, "poc_pct": 0.7, "poc_baseline_pct": 0.4,
                "poc_expected": 17.0,
                "nuclei": 116, "nuclei_pct": 2.6, "nuclei_baseline_pct": 0.8,
                "nuclei_expected": 33.9,
                "kev_cves": [{"cve": "CVE-2025-3248", "product": "Langflow"}]},
  "products": [{"key": "openclaw", "label": "OpenClaw", "category": "apps",
                "n": 677, "all_years": 677, "first_year": 2026, "kev": 0,
                "poc": 0, "top_cna": "VulnCheck", "top_cna_pct": 93.4}],
  "product_count": 151,
  "cnas": {"n": 4392, "cna_count": 40, "top3_pct": 69.0,
           "top": [{"cna": "GitHub_M", "n": 1230, "pct": 28.0}]},
  "headline": {"latest_year": 2025, "latest_ai": 692, "latest_share_pct": 1.4,
               "current_year": 2026, "current_ai": 3167,
               "current_share_pct": 3.5, "lead_label": "OpenClaw",
               "lead_n": 677, "lead_pct": 15.4}
}
```

Published records with a `datePublished`, by publication year. A record is
an AI-product CVE when the FIRST entry of `containers.cna.affected` with a
non-placeholder vendor or product classifies under
`pipeline/ai_products.py` (`classifier.version` / `reviewed` say which
table revision produced the file; bump the version on any table change).
Descriptions, CPEs and ADP containers are never read. `years` runs
gap-filled from the first year with an AI-product CVE to the edition's
year (empty when there is none — the page shows its no-data card); `named`
counts the records whose CNA container names any product (the ceiling for
any vendor/product classifier); `by_category` partitions `ai`;
`top_product` is the year's largest product family (null when `ai` is 0).
The site computes shares from the counts. `window` = the last `years`
publication years ending at the edition's year, partial year included;
`weights` are each year's share of the window's AI-product CVEs. Every
`baseline` figure is **year-matched**: the rate among the records that are
NOT AI-product CVEs, computed per year and weighted by `weights`.
`*_expected` = `n` × that unrounded rate (KEV shares round to the same
0.3% on both sides; the counts do not). `cwe.top` = the ten commonest
first-listed CWEs (CNA first, then ADP) among the window's AI-product CVEs;
`ai_specific.n` counts records citing an `ids` entry anywhere in their CNA
or ADP problem types. `exploited`: `kev` = in tonight's KEV catalog, `poc`
= public exploit code (`PocData.exploit_ids`: Exploit-DB or a Metasploit
exploit module), `nuclei` = a Nuclei template (detection, mostly not an
exploit); `kev_cves` lists every KEV-listed AI-product CVE in the window.
`products` = up to 15 product families by window count (`product_count`
families had one), with all-years count, first year, KEV and exploit-code
counts, and the CNA that published most of them. `cnas.top` = the top 5
CNAs of the window. `headline`: the latest COMPLETE year beside the
partial current year, and the window's largest product.

## site/data/attack_atlas.json  (Adversary Atlas instrument)

```json
{
  "generated_at": "...",
  "version": "20.0",
  "released": "2026-10-13",
  "bundle": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.0.json",
  "counts": {"groups": 178, "software": 842, "techniques": 706,
             "subtechniques": 479, "edges": 17589, "group_software": 1166,
             "group_technique": 4815, "software_technique": 11608},
  "tactics": [{"id": "TA0043", "name": "Reconnaissance"}, "..."],
  "ids": ["G0001", "...", "S0001", "...", "T1001", "T1001.001", "..."],
  "names": ["Axiom", "...", "Trojan.Mebromi", "...", "Data Obfuscation",
            "Junk Data", "..."],
  "software_types": "mtmmtt...",
  "aliases": [["Group 72"], "..."],
  "technique_tactics": ["12", "12", "12", "..."],
  "uses": ["186 189 190 198 ...", "...", "1376", "..."]
}
```

The current enterprise ATT&CK release's "uses" graph, built by
`pipeline/attack_atlas.py` from the latest bundle in MITRE's
`attack-stix-data` index (the fetch primitives of
`pipeline/fetch_attack.py`, no new upstream).

**Nodes** are the release's active groups (`intrusion-set`), software
(`malware` + `tool`) and techniques (`attack-pattern`, sub-techniques
included); objects carrying `revoked: true` or `x_mitre_deprecated: true`
are excluded, as in ATT&CK Releases. A node is an integer: its index in
`ids` / `names`. Groups come first, then software, then techniques
(`counts.groups` / `software` / `techniques` are the block sizes), each block
sorted by ATT&CK id, so indices are stable within a release and the ATT&CK
id (`G0007`, `S0002`, `T1059.001`) is the identity across releases. The page
links each id to attack.mitre.org and keeps ids, not indices, in its URL
hash. `names` are ATT&CK's `name` fields (a sub-technique's own short name;
the page prefixes the parent's).

**Edges** are active `uses` relationships in three directions only:
group → software, group → technique, software → technique. Relationships
that are revoked or deprecated, touch an excluded object, or start from a
campaign are dropped; a duplicated pair counts once. `uses` has one row per
group and per software node (in node order): that node's target indices,
ascending and unique, as one space-separated string. A group row's targets
are software or technique nodes; a software row's are technique nodes.
`counts.group_software` / `group_technique` / `software_technique` count
the edges per direction and `counts.edges` is their sum.

`tactics` is the enterprise matrix's tactic list in matrix order (ATT&CK
id and name). `technique_tactics` has one row per technique: indices into
`tactics` from its `mitre-attack` kill-chain phases, ascending (matrix
order), space-separated. `software_types` has one character per software
node, `m` (malware) or `t` (tool). `aliases` has one list per group: its
other names (`aliases` minus the canonical name). `bundle` is the URL the
graph was read from; `released` is the index's date for `version`.

Strings instead of integer arrays because the pipeline writes with
`indent=1`, which would put every index on its own line: v20.0 is 163 KB
raw / 42 KB gzipped this way. Snapshot, not a time series: the graph is
extracted once per release and cached in `.cache/attack_atlas_state.json`;
a lost cache is rebuilt from this published file (only when it still
passes this contract), so a normal night costs one `index.json` fetch.
`--skip-attack` and an ATT&CK outage carry the previous edition forward
with `"stale": true`. Validator: `pipeline/attack_atlas_contracts.py`
(every row decodes, indices are in range and of the right kind, the
blocks and per-direction counts reconcile). `meta.sources.atlas`
(`{fetched_at, version, node_count, edge_count}`, plus `stale: true` when
carried) records the release.

## site/data/claims_ledger.json  (Claims Ledger instrument)

```json
{
"schema_version": 1,
"generated_at": "2026-11-05T07:00:27Z",
"edition": "2026-11-04T09:49:50Z",
"near_share": 0.1,
"repo_blob": "https://github.com/Devko/CyberMon/blob/main/",
"summary": {"claims": 262, "pass": 262, "fail": 0, "skip": 0,
            "measured": 130, "near": 35, "exact": 2, "unlocated": 0},
"pages": {"home": {"label": "Overview", "href": "index.html"}, "...": {}},
"sections": {
"c2_weather": {"page": "c2", "num": "01", "label": "C2 servers over time",
               "href": "c2.html#s-c2_weather"},
"card:c2": {"page": "home", "num": "20", "label": "Botnet C2 Servers card",
            "href": "index.html"}},
"claims": [
{"quote": "Tonight's blocklist holds a handful of C2 servers.",
 "where": [{"section": "c2_today", "field": "headline", "line": 3244}],
 "file": "botnet_weather.json", "suite": "test_claims_c2",
 "guard": "check_a_handful_listed", "line": 121, "status": "pass",
 "measures": [{"value": 5, "lo": null, "hi": 10, "unit": "servers",
               "margin": 5, "share": 1, "side": "hi"}],
 "tightest": 0}]
}
```

Written by `tools/claims_ledger.py` (not by the pipeline) in the nightly,
right after the claims check, from the same `site/data`. One row per
`CLAIMS` row of every claims suite, in suite order. `where` lists each
editorial string that holds the quote (the anchor test's matching:
`{placeholders}` are wildcards, case and whitespace ignored): its section
key, the field under it (`headline`, `caption`, `stats[0].label`, …) and
its line in `site/js/editorial.js`. Section keys are editorial section ids,
`card:<module>` for a landing-page card, `motion:<scene>` for a clip, or a
top-level editorial key. `status` is `pass`, `fail` or `skip`; `message`
(fail and skip only) is the assertion message or the skip reason. `path`
appears only when the guard is defined outside `pipeline/tests/<suite>.py`;
`line` is its `def` line.

`measures` holds what the guard passed to `claims_support.record()`, in
call order: `value`, the bounds `lo`/`hi` (null when open), `unit`, an
optional `note` (which year or series), and the margin to the nearest
bound: `margin` in the value's unit, `share` = margin / |value| (or
/ |bound| when the value is 0), `side` (`lo`/`hi`). A negative margin is a
value past its bound. `exact: true` (omitted when false) marks a measure
with no room, `lo == hi` or a value and bound both 0; its `share` is
null. `tightest` indexes the measure with the smallest share (an exact one
only when none has a share), or is null. `summary.near` counts claims
whose tightest share is under `near_share`. Numbers are rounded to four
decimals. One line per page, section and claim keeps nightly diffs
readable; about 125 KB for 262 claims.

## site/data/alias_graph.json  (The Alias Graph instrument)

```json
{
  "generated_at": "...", "version": "20.0", "released": "2026-10-13",
  "rules_version": 1,
  "schemes": [
    {"id": "microsoft", "label": "Microsoft", "doc": "https://learn.microsoft.com/...",
     "forms": "adjective + weather family (Forest Blizzard, ...); Storm-NNNN; ...",
     "actors": 52, "names": 98},
    "... the rule table's ten schemes, in table order ..."
  ],
  "exceptions": [{"name": "fox kitten", "scheme": "crowdstrike",
                  "source": "ClearSky, Fox Kitten Campaign (2020)"}],
  "coverage": {"names": 539, "classified": 297, "no_rule": 238,
               "ambiguous": 1, "exception": 3},
  "actors": [
    {"name": "APT28", "schemes": ["microsoft", "crowdstrike", "mandiant", "secureworks"],
     "names": [{"name": "APT28", "status": "classified", "scheme": "mandiant"},
               {"name": "SNAKEMACKEREL", "status": "no_rule", "scheme": null},
               "..."]},
    {"name": "VOID MANTICORE", "schemes": ["microsoft", "crowdstrike", "secureworks"],
     "names": [{"name": "VOID MANTICORE", "status": "ambiguous", "scheme": null,
                "candidates": ["trendmicro", "checkpoint"]}, "..."]}
  ],
  "headline": {"actors": 109, "placed": 90, "two_plus": 62, "three_plus": 40,
               "max_schemes": 8}
}
```

Built by `naming_metrics.build_alias_graph` in the Threat Group Aliases
stage, from the same board as `naming.json` (ATT&CK groups with at least
one alias, in board order). No fetch, no state. Each group's ATT&CK name
(`names[0]`) and each alias is classified by the versioned rule table in
`pipeline/naming_schemes.py`: `classified` (the name has the documented
form of exactly one scheme), `no_rule`, `ambiguous` (the form of two or
more schemes; `candidates` lists them) or `exception` (a scheme's form, but
a cited publication shows another organisation coined it; `candidates`
names that scheme). `actors[].schemes` lists the schemes of a group's
classified names in table order; empty means the page tables the group
but cannot place it. `schemes[].actors` / `names` count groups and
classified names per scheme.

The validator (`pipeline/naming_contracts.py`) re-classifies every name
with today's table and fails on any difference, requires `rules_version`,
the scheme list (ids, labels, documentation links, forms) and
`exceptions` to equal the table, and reconciles the per-scheme counts,
`coverage` and `headline` with the names shipped. `headline` is null only
when the board is empty. About 65 KB at `indent=1`.

## site/data/sigma_coverage.json  (Detection Rules module, all 4 charts)

```json
{
  "generated_at": "...",
  "as_of": "2026-11-05",
  "source": {"commit": "77145ed8fae37f06acefe3822317bd2a93e8a8c5",
             "commit_date": "2026-11-05"},
  "catalog": {"rules": 3980, "active": 3807, "deprecated": 173,
              "technique_tagged": 3499, "mapped": 3499, "active_mapped": 3337,
              "files": 3980, "skipped": 0, "future_dated": 0,
              "first_rule_date": "2017-01-01", "first_quarter": "2017Q1"},
  "quarters": [{"quarter": "2026Q4", "start": "2026-10-01",
                "end": "2026-12-31", "partial": true, "added": 17,
                "deprecated": 1, "techniques": 227, "covered": 171,
                "pct": 75.3}],
  "years": [{"year": 2026, "partial": true, "added": 124, "deprecated": 7}],
  "coverage": {"techniques": 227, "covered": 171, "pct": 75.3,
               "peak": {"quarter": "2023Q1", "pct": 82.8, "covered": 159,
                        "techniques": 192}},
  "lag": {"follow_up_days": 730, "debut_after": "1.0",
          "debut_through": "2024-11-05", "n": 124, "before_debut": 50,
          "within_year": 16, "later": 32, "none": 26, "median_days": 275,
          "median_at_least_days": null, "median_exact": true},
  "cohorts": [{"year": 2026, "techniques": 14, "before_debut": 4,
               "within_year": 0, "later": 0, "none": 10,
               "min_follow_up_days": 23, "full_year": false}],
  "tactics": [{"id": "reconnaissance", "name": "Reconnaissance",
               "techniques": 12, "covered": 7, "pct": 58.3}],
  "attack": {"version": "20.0", "released": "2026-10-13",
             "first_version": "1.0", "first_released": "2018-01-17",
             "synced": ["1.0", "2.0", "..."],
             "tactics": [{"id": "reconnaissance", "name": "Reconnaissance"}],
             "revoked_to": {"T1086": "T1059.001"}},
  "techniques": [{"id": "T1001", "name": "Data Obfuscation",
                  "tactics": ["command-and-control"], "debut": "1.0",
                  "debut_date": "2018-01-17", "first_rule": "2019-03-24",
                  "rules": 2}],
  "retired_techniques": [{"id": "T1002", "debut": "1.0", "retired": "7.0"}]
}
```

Source: the `SigmaHQ/sigma` git repository (Detection Rule License 1.1),
read over the git protocol — `git ls-remote` nightly, a bare depth-1 clone
only when the head commit moved (`pipeline/fetch_sigma.py`). A **rule** is
a `.yml` file under a top-level `rules` / `rules-*` folder (`active`) or
under `deprecated/` (`deprecated`); `unsupported/`, `regression_data/`,
`tests/` and the rest are not counted. Four top-level fields are read with
a strict stdlib line reader (no YAML dependency; it matches PyYAML on all
3,980 files of the first edition): `date`, `modified`, `status` and the
`attack.tNNNN[.NNN]` entries of `tags`. A file with no usable `date` is
`skipped`; more than 2% skipped, or fewer than 1,000 rules, refuses the
snapshot. Rules dated after the edition are dropped (`future_dated`), so
`files = rules + skipped + future_dated`.

`as_of` is the date the edition was computed to; every `partial` flag,
follow-up and the lag cut-off are measured to it, and a carried-forward
edition keeps it while `generated_at` is restamped. `quarters` run
consecutively from the quarter of the earliest rule `date` to the `as_of`
quarter (`partial` marks it, and only it). `added` counts
every rule (active or deprecated) in the quarter of its own `date` — the
author's date, **not** the commit date, so every count is approximate, and
rules deleted outright (never moved to `deprecated/`) are invisible.
`deprecated` counts rules in `deprecated/` in the quarter of `modified`.
`years` is the same tally per calendar year (`partial` on the edition
year); both partitions sum to `catalog`.

The ATT&CK join (`pipeline/attack_techniques.py`): the technique list is
every **active** enterprise technique (`attack-pattern`, not a
sub-technique, neither revoked nor deprecated) in the latest release,
keyed by its ATT&CK id. `debut` is the first release in `attack.synced`
(the enterprise releases of `attack_churn.json`, whose `released` dates
give `debut_date`) whose bundle lists the id as active; `retired` is the
first later release that no longer does. A rule's tags are resolved by
following `attack.revoked_to` (MITRE's `revoked-by` relationships in the
latest bundle) and rolling sub-techniques up to the parent; tags that
resolve to no active technique cover nothing (`technique_tagged −
mapped`). `quarters[].techniques` counts today's techniques whose
`debut_date` is on or before the quarter end (or the edition date);
`covered` those with at least one rule alive then — dated on or before it
and, for a deprecated rule, `modified` after it. `pct` = 100 × covered /
techniques (1 decimal; null when no technique had debuted). `coverage` is
today's state over active rules only and equals the last quarter;
`peak` is the earliest quarter with the highest `pct`. `tactics` follow
the latest bundle's matrix order; a technique in two tactics counts in
both. `techniques[].rules` counts active rules; `first_rule` is the
earliest `date` of any rule (active or deprecated) tagging it.

`lag` and `cohorts` cover techniques whose `debut` is not the first synced
release (v1.0's techniques predate it). Wait = days from `debut_date` to
`first_rule`; a first rule dated on or before the debut is
`before_debut` (wait 0), otherwise `within_year` (≤ 365 days) or `later`;
`none` = no rule ever. `cohorts` group them by debut year
(`full_year` = every technique has ≥ 365 days of follow-up). The `lag`
median covers the techniques that debuted at least `follow_up_days`
before the edition (through `debut_through`), with `none` counted as
longer than any wait: `median_days` when exact (every open technique has
already waited longer than the median), else `median_at_least_days`, the
median with each open technique at the wait served so far.

**Reconstruct guarantee:** `attack.synced`, `attack.tactics`,
`attack.revoked_to`, `techniques[]` (id, name, tactics, debut) and
`retired_techniques[]` are exactly the technique-timeline state, so
`attack_techniques.reconstruct` rebuilds it from this file and a lost
cache never re-reads the ~40 ATT&CK bundles (a round-trip test pins it).
The parsed rules are cached under their head commit in
`.cache/sigma_state.json` (with the timeline); a lost cache costs one
shallow clone. **Red line:** the file carries counts and ATT&CK ids only —
no rule id (UUID), title, author or detection logic; the contract rejects
them. `"stale": true` appears when a SigmaHQ or ATT&CK-bundle failure
carried the previous edition forward. Validator:
`pipeline/sigma_contracts.py`.

`meta.json` carries `sources.sigma`: `{fetched_at, commit, commit_date,
rules, attack_version}`, marked `"stale": true` on a carry-forward.

## site/data/oss_maintainers.json  (Open-Source Maintainers module, all 3 charts)

```json
{
  "generated_at": "2026-11-05T07:18:02Z",
  "universe": {"edition": "2026-11", "rule_version": 1,
               "selected_at": "2026-11-05", "per_ecosystem": 250,
               "download_floor": 5000},
  "observed": {"first": "2026-11-05", "last": "2026-11-05",
               "refresh_days": 7, "max_age_days": 14},
  "scorecard_dates": {"max_age_days": 45, "first": "2026-10-19",
                      "last": "2026-11-05"},
  "ecosystems": [{
    "id": "npm", "packages": 250, "measured": 250, "missing": 0,
    "accounts": {"buckets": [{"label": "0", "n": 0}, {"label": "1", "n": 67},
                             {"label": "2", "n": 55}, {"label": "3", "n": 45},
                             {"label": "4–5", "n": 50},
                             {"label": "6–10", "n": 27},
                             {"label": "11+", "n": 6}],
                 "median": 3.0},
    "single_account": {"n": 67, "pct": 26.8, "accounts": 39, "largest": 17},
    "team_or_org": {"n": 0, "pct": 0.0},
    "shared": {"distinct_accounts": 403,
               "top": [{"k": 1, "n": 19, "pct": 7.6},
                       {"k": 5, "n": 53, "pct": 21.2},
                       {"k": 10, "n": 74, "pct": 29.6},
                       {"k": 25, "n": 120, "pct": 48.0}]},
    "scorecard": {"github_packages": 248, "repos": 192, "scored": 169,
                  "old_results": 5, "median_score": 5.4,
                  "checks": {"Maintained": [{"label": "inconclusive", "n": 0},
                                            {"label": "0", "n": 52},
                                            {"label": "1–4", "n": 15},
                                            {"label": "5–7", "n": 10},
                                            {"label": "8–10", "n": 92}],
                             "Code-Review": ["..."],
                             "Branch-Protection": ["..."],
                             "Signed-Releases": ["..."]},
                  "not_reported": {"Maintained": 0, "Code-Review": 0,
                                   "Branch-Protection": 0,
                                   "Signed-Releases": 0}}
  }]
}
```

The universe is a committed, versioned list (`pipeline/oss_universe.json`,
rule in `pipeline/oss_universe.py`): per registry, the first
`per_ecosystem` packages of ecosyste.ms's ranking by dependent packages
that are also among the registry's `download_floor` most-downloaded,
selected once on `selected_at`. `ecosystems` lists exactly npm, pypi,
crates, rubygems in that order; registries are never pooled.

Per registry: `measured` = packages the registry still has (`missing` =
404 on the registry; out of every denominator). `accounts.buckets`
partitions `measured` by the number of accounts that can publish the
package (npm: collaborators with write access; PyPI: Owner/Maintainer role
holders; crates.io: user owners; RubyGems: owners); bucket `0` holds
packages published only through a crates.io team, a PyPI organisation or
a RubyGems organisation. `single_account` = exactly one account and no
team or organisation; `team_or_org` = a team or organisation holds rights
(never counted as single); `single_account.accounts` = distinct accounts
that are the only publisher of a single-account package, `largest` = the
most single-account packages one such account holds. `shared.top[k]` =
packages that the k accounts
with rights on the most packages can publish between them (non-decreasing
in k). `scorecard` counts each distinct GitHub repository once per
registry: `github_packages` ≥ `repos` ≥ `scored` + `old_results`
(`scored` = repositories whose latest OpenSSF Scorecard result is at most
`scorecard_dates.max_age_days` old at the edition date; `old_results` =
older results, not scored); each check's buckets partition `scored` minus
`not_reported` (results without that check); `inconclusive` is
Scorecard's −1. `scorecard_dates` span Scorecard's own result dates (scan
time); `observed` spans CyberMon's lookups (observation time). A fresh
edition needs every observation within `max_age_days`; a carried-forward
(`"stale": true`) edition keeps its dates. No string may be a package,
account or repository name: the validator allows only dates, the edition
and the fixed labels. Validator: `pipeline/oss_contracts.py`.

`meta.json` carries `sources.oss`: `{fetched_at, edition, packages,
lookups, failed, oldest_observation}` (tonight's registry + Scorecard
lookups and how many failed), marked `"stale": true` when the module was
carried forward.

## site/data/csaf_adoption.json  (Machine-Readable Advisories module, all 3 charts)

```json
{
  "generated_at": "...",
  "current_year": 2026,
  "lister": {"name": "CSAF Lister des Bundesamts für ...",
             "url": "https://wid.cert-bund.de/.well-known/csaf-aggregator/aggregator.json",
             "last_updated": "2026-11-05T06:30:43.673+00:00",
             "listed": 15, "providers": 14, "publishers": 1},
  "sampling": {"k": 30, "new_cap": 450, "refresh_cap": 40,
               "nearly_all_pct": 90.0},
  "sources": [{"name": "Red Hat Product Security", "category": "vendor",
               "role": "csaf_trusted_provider", "kind": "provider",
               "status": "measured", "detail": "",
               "measured_on": "2026-11-05", "documents": 106765,
               "undated": 0, "by_year": [{"year": 1999, "n": 5}],
               "first_year": 1999, "last_year": 2026,
               "mix": {"vex": 75483, "advisory": 31282, "other": 0,
                       "unsampled": 0},
               "sample_n": 60,
               "fields": {"cvss": 96.7, "cwe": 76.3, "product_tree": 100.0,
                          "remediation": 76.4},
               "sample_groups": {"vex": {"n": 30, "cvss": 29, "cwe": 22,
                                         "product_tree": 30,
                                         "remediation": 20}}}],
  "years": [{"year": 2026, "n": 36321, "providers": 12}],
  "totals": {"listed": 15, "measured": 12, "carried": 0, "unmeasured": 3,
             "documents": 122714, "undated": 0,
             "mix": {"vex": 75584, "advisory": 32399, "other": 14731,
                     "unsampled": 0},
             "vex_pct": 61.6, "top_name": "Red Hat Product Security",
             "top_share_pct": 87.0, "vex_top_name": "Red Hat Product Security",
             "vex_top_share_pct": 99.9, "providers_with_vex": 5,
             "sampled_providers": 12, "sample_n": 308,
             "fields": {"cvss": {"nearly_all": 9, "none": 2}},
             "by_group": {"advisory": {"n": 176, "cvss": 97.7, "cwe": 93.8,
                                       "product_tree": 100.0,
                                       "remediation": 96.6}},
             "all_three_nearly_all": 6}
}
```

Source: the BSI CSAF Lister (`aggregator.json`, the lister csaf.io links
to) — its `csaf_providers` and `csaf_publishers` are the whole universe;
vendors that publish CSAF without being listed are not counted. Per
listed source the crawl (`pipeline/fetch_csaf.py`) reads the
provider-metadata.json and one document list per public distribution:
`changes.csv` for a `directory_url`; for a ROLIE feed labelled TLP:WHITE
or TLP:CLEAR, the `changes.csv` in the feed's folder when there is one,
else the feed. A directory that is the folder of a non-public feed is
skipped; a feed over a directory already read adds nothing. Documents
are deduplicated by URL (first listing wins). `by_year` counts documents
by initial-release year — the CSAF year folder, or the ROLIE `published`
date; a path without a year folder counts in `undated`. robots.txt is
obeyed (RFC 9309: 4xx = allow, 5xx/unreachable = disallow; `*`/`$`
wildcards; `Crawl-delay` kept per host).

`status`: `measured` (counted tonight), `carried` (failed tonight; the
row from `measured_on`, at most 14 days old), `robots`, `denied`
(401/403), `empty` (reachable, no documents) or `error`. Rows that are
not measured or carried carry zero documents, no `measured_on` and null
`fields`. Rows sort measured/carried first, then by documents
descending, then name.

Sample: per distribution, the `sampling.k` documents whose lower-cased
file name has the lowest SHA-256. Each sampled document's summary
(category; whether EVERY vulnerability has a CVSS vector / a CWE / a
remediation — none of the three when it has no vulnerability entries;
whether the product tree names a product) is cached by URL and change
time in `.cache/csaf_state.json.gz`; changed documents are refetched up to
`refresh_cap` a night, new sample members up to `new_cap`. `mix` is
estimated per distribution (count × sample share, largest-remainder
rounding, so it sums to `documents`; `unsampled` holds distributions whose
sample could not be read). `fields` is the document-weighted mean of the
distributions' sample shares (null without a sample). `sample_groups`
are the raw sampled counts per category group; `totals.by_group` pools
them over all measured rows (each sampled document weighs one).
Partitions must add up: `by_year` + `undated` = `documents`; `mix` sums to
`documents`; `years` equals the sum over measured/carried rows; totals
equal row sums. `current_year` equals the edition's year, except on a
stale (carried-forward) edition, where it may be earlier.
Validator: `pipeline/csaf_contracts.py`.

`meta.json` carries `sources.csaf`: `{fetched_at, listed, measured,
documents, requests, docs_fetched}`, marked `"stale": true` when a lister
outage carried the module forward.
