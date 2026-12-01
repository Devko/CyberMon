"""Time-to-PoC metrics (time_to_poc.json).

The attacker's clock: for every CVE with dated public exploit code, the
gap in days from the CVE record's publication to the FIRST dated public
exploit. Only Exploit-DB dates the artifact itself (``date_published``),
so only Exploit-DB dates the clock. Metasploit's ``disclosure_date`` is
the vulnerability's disclosure, not the module's publication, and is
reported in the audit block but never used as a code date (it was, as a
stand-in, before 2026-09-20). Nuclei templates are detection checks with
no dates: they contribute a separate detection-coverage count, never
exploit coverage or dating. See pipeline/fetch_poc.py.

Three sections:

* **hero** — median/IQR of the gap per CVE publication year over the
  matched cohort (a dated PoC AND a publication date in the corpus).
  Negative gaps are KEPT, never floored: a PoC that predates the CVE
  record is real (exploit code published while the id was reserved) —
  the KEV-latency precedent. Retroactively assigned records
  (metrics.is_retroactive_record: an old vulnerability given a CVE
  years later) are left out and counted in ``matched.retroactive_cves``:
  their gap times a cataloguing campaign, not exploit code, and after
  Exploit-DB linked about 2,000 of them on 2026-11-23 they were most of
  the 2025 and 2026 cohorts. Honesty: this measures PUBLIC PoC code in three trackers —
  a lower bound on tooling and an undercount of private exploits — and
  recent cohorts are right-censored (a 2025 CVE has had months, not
  years, to attract a PoC), which the methodology owns.
* **kev_preempt** — the share of KEV entries whose first public PoC
  predates their KEV ``dateAdded``. The 2021-22 seeding era is reported
  separately from the trend cohort (kev_metrics.LAUNCH_CUTOFF): a
  back-catalog import of years-old CVEs is trivially preempted by
  equally old exploit code, which measures backlog age, not the race.
* **coverage** — share of the latest complete year's published records
  with tracked public exploit code (an Exploit-DB entry or a Metasploit
  exploit module), per CVSS severity bucket (the effective score the
  Score-vs-Reality chart uses, same bucketing as ``Aggregator.flood`` —
  coverage reuses that tally, never rebuckets). Detection-template
  coverage (Nuclei) rides beside it as ``with_detection``, kept apart.
  Retroactive records leave numerator and denominator alike
  (``retroactive_excluded``): they are not that year's disclosures.

Years/buckets below ``min_n`` never plot (a median of three gaps is an
anecdote). ``catalog`` is the audit block: per-source totals, extraction
and dating counts, and the corpus join coverage.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import date
from typing import Iterable

from .fetch_kev import KevEntry
from .fetch_poc import PocData
from .kev_metrics import LAUNCH_CUTOFF, _parse_date
from datetime import timedelta

from .metrics import Aggregator, _pct, _quartiles, _r1

# Half-width, in days, of the like-for-like arming window (see
# _build_arming). A quarter: long enough that almost all arming that
# happens near disclosure is inside it, short enough that every cohort
# in the corpus — including a part-finished current year — has had the
# full window to produce it.
ARMING_HORIZON_DAYS = 90

# How long the public trackers are allowed to finish indexing before a
# cohort year counts as settled. Exploit-DB and Metasploit add entries
# for older disclosures continuously, so a cohort whose arming window
# only just closed is still missing exploits that will appear later and
# reads SLOWER than it will finally prove to be. A year stays flagged
# ``provisional`` until its window has been closed for this long — the
# page draws those points differently and no verdict may rest on them
# alone, because the bias points in the direction most likely to be
# misread as a trend.
ARMING_INGESTION_ALLOWANCE_DAYS = 365

# Minimum matched CVEs a cohort year needs before its like-for-like
# median charts. Stricter than the hero's ``min_n`` on purpose: this is
# the AI Alibi's PRIMARY metric, and inside a +/-90-day window a cohort
# of a dozen gaps is a coin toss wearing a unit. Emitted as
# ``arming.min_n`` so the contract can hold every charted row to it.
ARMING_MIN_N = 30

# The offline-fixture floor: a run built with ``min_n=1`` (the
# hand-written fixture corpus) inherits that floor for the arming series
# too, so the tiny corpus still charts. Any other threshold must be passed
# explicitly as ``arming_min_n`` — a production ``min_n`` of 15 does NOT
# silently become 30 or 15; it is ARMING_MIN_N unless the caller says
# otherwise.
FIXTURE_MIN_N = 1

# Severity-bucket key (Aggregator.flood) -> grid CVSS bucket label, in
# chart order (metrics.cvss_bucket's mapping, spelled once here).
_SEVERITY_TO_BUCKET = (("low", "0.0-3.9"), ("medium", "4.0-6.9"),
                       ("high", "7.0-8.9"), ("critical", "9.0-10.0"))


def _share_block(with_poc: int, preempted: int) -> dict:
    return {"with_poc_date": with_poc, "preempted": preempted,
            "pct_preempted": _pct(preempted, with_poc)}


def _build_arming(agg: Aggregator, first_poc: dict[str, str],
                  generated_at: str, min_n: int) -> dict:
    """The like-for-like clock: median gap inside a SYMMETRIC +/-horizon
    window, over cohorts old enough to have had the whole window.

    The hero series above is the honest raw record, but it is not
    comparable across years, for two reasons this section removes:

    * **Cohort maturity (right-censoring).** The hero's cohort is "CVEs
      that have a public PoC", so a 2019 record has had years to qualify
      and a record published last month has had weeks. Here every cohort
      is cut at ``generated_at - horizon``, so all of them have had
      exactly the same time to arm, and a part-finished current year is
      as comparable as a finished one. This is what lets the current
      year appear at all.
    * **Back-catalogued exploits.** Bounding the window BELOW as well as
      above is the other half. A gap of -4,452 days is an old exploit
      finally receiving a CVE id — a cataloguing event, not a fast one —
      and it drags a one-sided median arbitrarily negative (it is why
      the raw 2025 median reads -12d off a p25 of -4,452). Inside
      +/-horizon the statistic measures arming near disclosure, which is
      the thing the word "window" is supposed to mean.

    What it deliberately does NOT do is divide by all published CVEs.
    That rate collapses from ~45% to under 1% across the record, but
    almost entirely because annual CVE volume grew from ~5,700 to
    ~40,000 — a coverage story (which the coverage chart already tells)
    masquerading as a speed one.

    Remaining honesty note, carried in the page copy: this fixes cohort
    maturity, not tracker INGESTION lag. Exploit-DB and Metasploit add
    entries for older disclosures over time, so the newest cohort is
    still missing arming that will appear later, and reads slightly slow.

    ``min_n`` is the charting floor for this series (:data:`ARMING_MIN_N`
    in production); it ships in the payload as ``min_n``.
    """
    horizon = ARMING_HORIZON_DAYS
    observed_through = date.fromisoformat(generated_at[:10]) - \
        timedelta(days=horizon)

    gaps_by_year: dict[int, list[int]] = defaultdict(list)
    for cve, poc_date_s in first_poc.items():
        published = _parse_date(agg.poc_published_dates.get(cve))
        poc_date = _parse_date(poc_date_s)
        if published is None or poc_date is None:
            continue
        if published > observed_through:
            continue  # cohort has not had the full window yet
        if cve in agg.poc_retroactive_ids:
            continue  # see build_time_to_poc's hero
        gap = (poc_date - published).days
        if -horizon <= gap <= horizon:
            gaps_by_year[published.year].append(gap)

    observed_on = date.fromisoformat(generated_at[:10])
    years = []
    for year in sorted(gaps_by_year):
        gaps = gaps_by_year[year]
        n = len(gaps)
        if n < min_n:
            continue
        _p25, median, _p75 = _quartiles([float(v) for v in gaps])
        # A cohort's arming window closes `horizon` days after the year's
        # last day; it is settled once the trackers have had the
        # ingestion allowance on top of that to finish indexing it.
        settled_on = date(year, 12, 31) + timedelta(
            days=horizon + ARMING_INGESTION_ALLOWANCE_DAYS)
        years.append({
            "year": year, "n": n,
            "median_days": _r1(median),
            "pct_within_week": _pct(sum(1 for v in gaps if v <= 7), n),
            "pct_negative": _pct(sum(1 for v in gaps if v < 0), n),
            "provisional": observed_on < settled_on,
        })

    return {
        "horizon_days": horizon,
        "ingestion_allowance_days": ARMING_INGESTION_ALLOWANCE_DAYS,
        "observed_through": observed_through.isoformat(),
        "min_n": min_n,
        "years": years,
    }


def build_time_to_poc(agg: Aggregator, poc: PocData,
                      kev_entries: Iterable[KevEntry], generated_at: str,
                      *, min_n: int = 10,
                      arming_min_n: int | None = None) -> dict:
    """Assemble the time_to_poc.json object (contract:
    pipeline/poc_contracts.py; doc: docs/data-contracts.md).

    ``min_n`` floors the hero years, the KEV-preempt years and the
    coverage buckets. ``arming_min_n`` floors the like-for-like arming
    series and is deliberately separate: None resolves to
    :data:`ARMING_MIN_N`, except that a fixture-floor run (``min_n`` of
    :data:`FIXTURE_MIN_N`) inherits its floor so the offline corpus still
    charts. No other ``min_n`` value ever leaks into the arming threshold.
    """
    if arming_min_n is None:
        arming_min_n = min_n if min_n <= FIXTURE_MIN_N else ARMING_MIN_N
    if arming_min_n < 1:
        raise ValueError(f"arming_min_n must be >= 1, got {arming_min_n}")
    first_poc = poc.first_poc_dates

    # ---- hero: publication -> first public PoC ---------------------------
    gaps_by_year: dict[int, list[int]] = defaultdict(list)
    matched = unmatched = retroactive = 0
    for cve, poc_date_s in first_poc.items():
        published = _parse_date(agg.poc_published_dates.get(cve))
        poc_date = _parse_date(poc_date_s)
        if published is None or poc_date is None:
            unmatched += 1
            continue
        matched += 1
        # Matched but not charted: a retroactive record's "disclosure" is
        # the cataloguing of an old exploit (metrics.is_retroactive_record).
        if cve in agg.poc_retroactive_ids:
            retroactive += 1
            continue
        gaps_by_year[published.year].append((poc_date - published).days)

    years = []
    for year in sorted(gaps_by_year):
        gaps = gaps_by_year[year]
        if len(gaps) < min_n:
            continue
        p25, median, p75 = _quartiles([float(v) for v in gaps])
        n = len(gaps)
        years.append({
            "year": year, "n": n,
            "median_days": _r1(median),
            "p25_days": _r1(p25), "p75_days": _r1(p75),
            "pct_negative": _pct(sum(1 for v in gaps if v < 0), n),
            "pct_within_week": _pct(sum(1 for v in gaps if v <= 7), n),
        })

    # Headline never leans on the partial current year (house rule); the
    # baseline prefers a ten-year lookback, else the earliest surviving year.
    current_year = int(generated_at[:4])
    full_years = [row for row in years if row["year"] < current_year]
    latest = full_years[-1] if full_years else (years[-1] if years else None)
    latest_year = latest["year"] if latest else 0
    by_year = {row["year"]: row for row in years}
    baseline = by_year.get(latest_year - 10, years[0] if years else None)

    hero = {
        "matched": {"dated_cves": len(first_poc), "matched_cves": matched,
                    "unmatched_cves": unmatched,
                    "retroactive_cves": retroactive},
        "years": years,
        "headline": {
            "latest_year": latest_year,
            "median_days_latest": latest["median_days"] if latest else 0.0,
            "pct_negative_latest": latest["pct_negative"] if latest else 0.0,
            "baseline_year": baseline["year"] if baseline else 0,
            "median_days_baseline":
                baseline["median_days"] if baseline else 0.0,
        },
    }

    # ---- PoC before the government confirms ------------------------------
    cutoff = date.fromisoformat(LAUNCH_CUTOFF)
    entries = list(kev_entries)
    trend_with = trend_pre = seed_with = seed_pre = 0
    year_total: dict[int, int] = defaultdict(int)
    year_with: dict[int, int] = defaultdict(int)
    year_pre: dict[int, int] = defaultdict(int)
    for entry in entries:
        added = _parse_date(entry.date_added)
        if added is None:
            continue
        year_total[added.year] += 1
        poc_date = _parse_date(first_poc.get(entry.cve_id))
        if poc_date is None:
            continue
        preempted = poc_date < added
        year_with[added.year] += 1
        year_pre[added.year] += preempted
        if added < cutoff:
            seed_with += 1
            seed_pre += preempted
        else:
            trend_with += 1
            trend_pre += preempted

    preempt_years = []
    for year in sorted(year_total):
        if year_with[year] < min_n:
            continue
        preempt_years.append({
            "year": year, "total_added": year_total[year],
            **_share_block(year_with[year], year_pre[year]),
        })

    kev_preempt = {
        "cutoff": LAUNCH_CUTOFF,
        "total_kev": len(entries),
        "trend": _share_block(trend_with, trend_pre),
        "seeding": _share_block(seed_with, seed_pre),
        "years": preempt_years,
    }

    # ---- coverage by CVSS bucket, latest complete year -------------------
    # Latest complete year with published records; if the corpus ends
    # earlier (frozen fixtures), the newest year it has.
    candidates = [y for y in agg.published_by_year if y < current_year]
    window_year = max(candidates) if candidates else \
        max(agg.published_by_year, default=0)
    # Retroactive records leave the denominators as they left the tallies
    # (Aggregator.add never counts them as coverage).
    retro = agg.retroactive_flood.get(window_year, {})
    totals = {s: n - retro.get(s, 0)
              for s, n in agg.flood.get(window_year, {}).items()}
    covered = agg.poc_flood.get(window_year, {})
    detected = agg.detection_flood.get(window_year, {})
    buckets = []
    for severity, bucket in _SEVERITY_TO_BUCKET:
        total = totals.get(severity, 0)
        if total < min_n:
            continue
        with_poc = covered.get(severity, 0)
        buckets.append({"bucket": bucket, "total": total,
                        "with_poc": with_poc,
                        "pct": _pct(with_poc, total),
                        "with_detection": detected.get(severity, 0)})
    unscored_total = totals.get("unscored", 0)
    coverage = {
        "window_year": window_year,
        "retroactive_excluded": sum(retro.values()),
        "buckets": buckets,
        "unscored": {"total": unscored_total,
                     "with_poc": covered.get("unscored", 0),
                     "pct": _pct(covered.get("unscored", 0),
                                 unscored_total),
                     "with_detection": detected.get("unscored", 0)},
    }

    # ---- catalog (audit block) -------------------------------------------
    catalog = {
        "exploitdb": {"entries": poc.edb_entries,
                      "with_cve": poc.edb_entries_with_cve,
                      "cves": len(poc.edb_ids),
                      "dated_cves": len(poc.edb_dates)},
        # ``cves`` and the dated count describe EXPLOIT modules; the
        # disclosure dates are the vulnerability's, kept for the audit
        # only, and ``dated_cves`` is 0 by construction: no Metasploit
        # date ever dates the clock.
        "metasploit": {"modules": poc.msf_modules,
                       "with_cve": poc.msf_modules_with_cve,
                       "exploit_modules_with_cve":
                           poc.msf_exploit_modules_with_cve,
                       "cves": len(poc.msf_ids),
                       "other_cves": len(poc.msf_other_ids),
                       "dated_cves": 0,
                       "disclosure_dated_cves":
                           len(poc.msf_disclosure_dates)},
        "nuclei": {"templates": poc.nuclei_templates,
                   "cves": len(poc.nuclei_ids)},
        # exploit_cves is the coverage/Field join (exploit code only);
        # union_cves is every tracked artifact of any kind.
        "exploit_cves": len(poc.exploit_ids),
        "union_cves": len(poc.all_ids),
        "dated_cves": len(first_poc),
        "matched_in_corpus": len(agg.poc_published_dates),
    }

    return {
        "generated_at": generated_at,
        "hero": hero,
        "arming": _build_arming(agg, first_poc, generated_at, arming_min_n),
        "kev_preempt": kev_preempt,
        "coverage": coverage,
        "catalog": catalog,
    }
