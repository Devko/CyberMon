"""Contract for the Time-to-PoC output (time_to_poc.json).

Hand-rolled stdlib validator, own module (the epssvol_contracts /
roster_contracts precedent), merged into pipeline/contracts.py's dispatch.

Module-specific rules beyond the shared helpers:

* the hero's gap medians may legitimately be NEGATIVE (a PoC predating
  the CVE record is kept as signal), so they are range-checked as plain
  bounded numbers, not through ``_check_year_stat``'s score keys;
* internal arithmetic is enforced: preempted counts can never exceed the
  matched counts they are drawn from, coverage ``with_poc`` can never
  exceed ``total``, and the catalog's dated/union counts must nest —
  a violation means the builder or a source parse broke, and publishing
  it would chart an impossibility;
* the arming section's ``provisional`` flag is RE-DERIVED from
  ``observed_through``, ``ingestion_allowance_days`` and the year (the
  ai_contracts ``cut_year`` precedent) rather than trusted — it decides
  whether the AI Alibi may rest a verdict on that cohort, so a flag that
  disagrees with the dates it summarizes is a verdict nothing backs.
  ``arming.min_n`` is optional only because editions published before
  it existed lack it; when present every charted row must meet it.
* ``hero.matched.retroactive_cves`` and ``coverage.retroactive_excluded``
  (retroactively assigned records left out of the clock and the coverage
  denominators) are optional for editions before 2026-12-01; when
  present, the retroactive count is part of ``matched_cves`` and the
  charted years can never hold more than the remainder.
"""
from __future__ import annotations

from datetime import date, timedelta
from typing import Any, Callable

from .contracts import (CVSS_BUCKETS, DATE_RE, _check_generated_at,
                        _check_int, _check_list, _check_num, _check_sorted,
                        _check_str, _fail, _get)

# Widest plausible publication->PoC gap in days, either direction (the
# corpus spans ~40 years; a gap outside this window is corrupt data).
_GAP_LIMIT = 20000.0


def _check_share(obj: Any, path: str) -> None:
    with_poc = _get(obj, "with_poc_date", path)
    preempted = _get(obj, "preempted", path)
    _check_int(with_poc, f"{path}.with_poc_date")
    _check_int(preempted, f"{path}.preempted")
    if preempted > with_poc:
        _fail(f"{path}.preempted",
              f"preempted ({preempted}) exceeds with_poc_date ({with_poc})")
    _check_num(_get(obj, "pct_preempted", path),
               f"{path}.pct_preempted", 0.0, 100.0)


def _check_coverage_row(obj: Any, path: str) -> None:
    total = _get(obj, "total", path)
    with_poc = _get(obj, "with_poc", path)
    _check_int(total, f"{path}.total")
    _check_int(with_poc, f"{path}.with_poc")
    if with_poc > total:
        _fail(f"{path}.with_poc",
              f"with_poc ({with_poc}) exceeds total ({total})")
    _check_num(_get(obj, "pct", path), f"{path}.pct", 0.0, 100.0)
    # Detection-template coverage (Nuclei) is tallied beside exploit
    # coverage, never inside it. Optional only for editions written
    # before the split.
    if "with_detection" in obj:
        with_detection = obj["with_detection"]
        _check_int(with_detection, f"{path}.with_detection")
        if with_detection > total:
            _fail(f"{path}.with_detection",
                  f"with_detection ({with_detection}) exceeds total ({total})")


def _validate_time_to_poc(obj: Any) -> None:
    _check_generated_at(obj, "time_to_poc")

    # ---- hero -------------------------------------------------------------
    hero = _get(obj, "hero", "time_to_poc")
    matched = _get(hero, "matched", "time_to_poc.hero")
    dated = _get(matched, "dated_cves", "time_to_poc.hero.matched")
    m = _get(matched, "matched_cves", "time_to_poc.hero.matched")
    um = _get(matched, "unmatched_cves", "time_to_poc.hero.matched")
    for key, v in (("dated_cves", dated), ("matched_cves", m),
                   ("unmatched_cves", um)):
        _check_int(v, f"time_to_poc.hero.matched.{key}")
    if m + um != dated:
        _fail("time_to_poc.hero.matched",
              f"matched_cves ({m}) + unmatched_cves ({um}) must equal "
              f"dated_cves ({dated})")
    retro = matched.get("retroactive_cves") if isinstance(matched, dict)         else None
    if retro is not None:
        _check_int(retro, "time_to_poc.hero.matched.retroactive_cves")
        if retro > m:
            _fail("time_to_poc.hero.matched.retroactive_cves",
                  f"cannot exceed matched_cves ({m})")

    years = _check_list(_get(hero, "years", "time_to_poc.hero"),
                        "time_to_poc.hero.years")
    seen_years = []
    for i, row in enumerate(years):
        path = f"time_to_poc.hero.years[{i}]"
        year = _get(row, "year", path)
        _check_int(year, f"{path}.year", minimum=1988)
        seen_years.append(year)
        _check_int(_get(row, "n", path), f"{path}.n", minimum=1)
        for key in ("median_days", "p25_days", "p75_days"):
            _check_num(_get(row, key, path), f"{path}.{key}",
                       -_GAP_LIMIT, _GAP_LIMIT)
        if not row["p25_days"] <= row["median_days"] <= row["p75_days"]:
            _fail(path, "p25_days <= median_days <= p75_days violated")
        for key in ("pct_negative", "pct_within_week"):
            _check_num(_get(row, key, path), f"{path}.{key}", 0.0, 100.0)
    _check_sorted(seen_years, "time_to_poc.hero.years")
    if len(set(seen_years)) != len(seen_years):
        _fail("time_to_poc.hero.years", "duplicate years")
    if retro is not None and sum(r["n"] for r in years) > m - retro:
        _fail("time_to_poc.hero.years",
              f"charted n ({sum(r['n'] for r in years)}) exceeds the "
              f"non-retroactive matched CVEs ({m - retro})")

    headline = _get(hero, "headline", "time_to_poc.hero")
    _check_int(_get(headline, "latest_year", "time_to_poc.hero.headline"),
               "time_to_poc.hero.headline.latest_year")
    _check_int(_get(headline, "baseline_year", "time_to_poc.hero.headline"),
               "time_to_poc.hero.headline.baseline_year")
    for key in ("median_days_latest", "median_days_baseline"):
        _check_num(_get(headline, key, "time_to_poc.hero.headline"),
                   f"time_to_poc.hero.headline.{key}",
                   -_GAP_LIMIT, _GAP_LIMIT)
    _check_num(_get(headline, "pct_negative_latest",
                    "time_to_poc.hero.headline"),
               "time_to_poc.hero.headline.pct_negative_latest", 0.0, 100.0)

    # ---- arming (the like-for-like clock) ---------------------------------
    arming = _get(obj, "arming", "time_to_poc")
    horizon = _get(arming, "horizon_days", "time_to_poc.arming")
    _check_int(horizon, "time_to_poc.arming.horizon_days", minimum=1)
    allowance = _get(arming, "ingestion_allowance_days", "time_to_poc.arming")
    _check_int(allowance, "time_to_poc.arming.ingestion_allowance_days",
               minimum=0)
    observed_through = _get(arming, "observed_through", "time_to_poc.arming")
    _check_str(observed_through, "time_to_poc.arming.observed_through",
               DATE_RE)
    try:
        observed_through_date = date.fromisoformat(observed_through)
    except ValueError:
        _fail("time_to_poc.arming.observed_through",
              f"not a real date: {observed_through!r}")
    # Optional only for editions that predate the field (see module
    # docstring); the builder always emits it now.
    arming_min_n = arming.get("min_n")
    if arming_min_n is not None:
        _check_int(arming_min_n, "time_to_poc.arming.min_n", minimum=1)
    arows = _check_list(_get(arming, "years", "time_to_poc.arming"),
                        "time_to_poc.arming.years")
    aseen = []
    for i, row in enumerate(arows):
        path = f"time_to_poc.arming.years[{i}]"
        year = _get(row, "year", path)
        _check_int(year, f"{path}.year", minimum=1988)
        aseen.append(year)
        n = _get(row, "n", path)
        _check_int(n, f"{path}.n", minimum=1)
        if arming_min_n is not None and n < arming_min_n:
            _fail(f"{path}.n",
                  f"charted with n={n}, below arming.min_n={arming_min_n}")
        # The window is SYMMETRIC and bounded, and that is the whole
        # point of this section: a median outside it means the bound was
        # not applied and the statistic is the one-sided one again,
        # which would silently reintroduce the back-catalogue drag.
        _check_num(_get(row, "median_days", path), f"{path}.median_days",
                   float(-horizon), float(horizon))
        for key in ("pct_within_week", "pct_negative"):
            _check_num(_get(row, key, path), f"{path}.{key}", 0.0, 100.0)
        provisional = _get(row, "provisional", path)
        if not isinstance(provisional, bool):
            _fail(f"{path}.provisional", "must be a bool")
        # Re-derived, never trusted. The builder's rule: a cohort's window
        # closes `horizon` days after Dec 31 and settles `allowance` days
        # after that; observed_through is observed_on - horizon, so the
        # horizon cancels and the cohort is settled exactly when
        # observed_through has reached Dec 31 + allowance.
        settled = date(year, 12, 31) + timedelta(days=allowance)
        expected = observed_through_date < settled
        if provisional != expected:
            _fail(f"{path}.provisional",
                  f"{provisional} disagrees with the dates: cohort {year} "
                  f"settles once observed_through reaches {settled}, and "
                  f"observed_through is {observed_through}")
        # Every negative gap is also <= 7 days, so this nesting holds
        # here exactly as it does on the hero cohort.
        if row["pct_negative"] > row["pct_within_week"] + 0.05:
            _fail(f"{path}.pct_negative",
                  f"pct_negative ({row['pct_negative']}) exceeds "
                  f"pct_within_week ({row['pct_within_week']})")
    _check_sorted(aseen, "time_to_poc.arming.years")
    if len(set(aseen)) != len(aseen):
        _fail("time_to_poc.arming.years", "duplicate years")

    # ---- kev_preempt ------------------------------------------------------
    kp = _get(obj, "kev_preempt", "time_to_poc")
    _check_str(_get(kp, "cutoff", "time_to_poc.kev_preempt"),
               "time_to_poc.kev_preempt.cutoff")
    _check_int(_get(kp, "total_kev", "time_to_poc.kev_preempt"),
               "time_to_poc.kev_preempt.total_kev")
    _check_share(_get(kp, "trend", "time_to_poc.kev_preempt"),
                 "time_to_poc.kev_preempt.trend")
    _check_share(_get(kp, "seeding", "time_to_poc.kev_preempt"),
                 "time_to_poc.kev_preempt.seeding")
    rows = _check_list(_get(kp, "years", "time_to_poc.kev_preempt"),
                       "time_to_poc.kev_preempt.years")
    kp_years = []
    for i, row in enumerate(rows):
        path = f"time_to_poc.kev_preempt.years[{i}]"
        year = _get(row, "year", path)
        _check_int(year, f"{path}.year", minimum=1990)
        kp_years.append(year)
        total_added = _get(row, "total_added", path)
        _check_int(total_added, f"{path}.total_added", minimum=1)
        _check_share(row, path)
        if row["with_poc_date"] > total_added:
            _fail(f"{path}.with_poc_date",
                  f"with_poc_date ({row['with_poc_date']}) exceeds "
                  f"total_added ({total_added})")
    _check_sorted(kp_years, "time_to_poc.kev_preempt.years")
    if len(set(kp_years)) != len(kp_years):
        _fail("time_to_poc.kev_preempt.years", "duplicate years")

    # ---- coverage ---------------------------------------------------------
    cov = _get(obj, "coverage", "time_to_poc")
    _check_int(_get(cov, "window_year", "time_to_poc.coverage"),
               "time_to_poc.coverage.window_year", minimum=1990)
    if isinstance(cov, dict) and "retroactive_excluded" in cov:
        _check_int(cov["retroactive_excluded"],
                   "time_to_poc.coverage.retroactive_excluded")
    buckets = _check_list(_get(cov, "buckets", "time_to_poc.coverage"),
                          "time_to_poc.coverage.buckets")
    labels = []
    for i, row in enumerate(buckets):
        path = f"time_to_poc.coverage.buckets[{i}]"
        bucket = _get(row, "bucket", path)
        if bucket not in CVSS_BUCKETS:
            _fail(f"{path}.bucket", f"unknown bucket {bucket!r}")
        labels.append(bucket)
        _check_coverage_row(row, path)
    # Buckets appear in ascending-severity chart order, no duplicates
    # (min_n may drop some, so a subset is legal — the order is not).
    if labels != [b for b in CVSS_BUCKETS if b in set(labels)]:
        _fail("time_to_poc.coverage.buckets",
              f"buckets must follow the {CVSS_BUCKETS} order without "
              f"duplicates, got {labels}")
    _check_coverage_row(_get(cov, "unscored", "time_to_poc.coverage"),
                        "time_to_poc.coverage.unscored")

    # ---- catalog ----------------------------------------------------------
    cat = _get(obj, "catalog", "time_to_poc")
    edb = _get(cat, "exploitdb", "time_to_poc.catalog")
    for key in ("entries", "with_cve", "cves", "dated_cves"):
        _check_int(_get(edb, key, "time_to_poc.catalog.exploitdb"),
                   f"time_to_poc.catalog.exploitdb.{key}")
    if edb["with_cve"] > edb["entries"]:
        _fail("time_to_poc.catalog.exploitdb.with_cve",
              "cannot exceed entries")
    if edb["dated_cves"] > edb["cves"]:
        _fail("time_to_poc.catalog.exploitdb.dated_cves",
              "cannot exceed cves (dating is a subset of coverage)")
    msf = _get(cat, "metasploit", "time_to_poc.catalog")
    for key in ("modules", "with_cve", "cves", "dated_cves"):
        _check_int(_get(msf, key, "time_to_poc.catalog.metasploit"),
                   f"time_to_poc.catalog.metasploit.{key}")
    if msf["with_cve"] > msf["modules"]:
        _fail("time_to_poc.catalog.metasploit.with_cve",
              "cannot exceed modules")
    if msf["dated_cves"] > msf["cves"]:
        _fail("time_to_poc.catalog.metasploit.dated_cves",
              "cannot exceed cves (dating is a subset of coverage)")
    # Since 2026-09-20 Metasploit dates nothing (disclosure_date is the
    # vulnerability's, not the module's) and only exploit modules count
    # as coverage; editions carrying the split keys must obey it.
    # Optional only for editions written before the split.
    if "exploit_modules_with_cve" in msf:
        for key in ("exploit_modules_with_cve", "other_cves",
                    "disclosure_dated_cves"):
            _check_int(_get(msf, key, "time_to_poc.catalog.metasploit"),
                       f"time_to_poc.catalog.metasploit.{key}")
        if msf["exploit_modules_with_cve"] > msf["with_cve"]:
            _fail("time_to_poc.catalog.metasploit.exploit_modules_with_cve",
                  "cannot exceed with_cve")
        if msf["dated_cves"] != 0:
            _fail("time_to_poc.catalog.metasploit.dated_cves",
                  "Metasploit disclosure dates never date exploit code; "
                  "dated_cves must be 0")
    nuc = _get(cat, "nuclei", "time_to_poc.catalog")
    for key in ("templates", "cves"):
        _check_int(_get(nuc, key, "time_to_poc.catalog.nuclei"),
                   f"time_to_poc.catalog.nuclei.{key}")
    union = _get(cat, "union_cves", "time_to_poc.catalog")
    dated_cat = _get(cat, "dated_cves", "time_to_poc.catalog")
    matched_corpus = _get(cat, "matched_in_corpus", "time_to_poc.catalog")
    _check_int(union, "time_to_poc.catalog.union_cves")
    _check_int(dated_cat, "time_to_poc.catalog.dated_cves")
    _check_int(matched_corpus, "time_to_poc.catalog.matched_in_corpus")
    if dated_cat > union:
        _fail("time_to_poc.catalog.dated_cves", "cannot exceed union_cves")
    # Optional only for editions written before the exploit/detection
    # split: exploit code is a subset of every tracked artifact, and
    # everything dated is exploit code.
    if "exploit_cves" in cat:
        exploit_cat = _get(cat, "exploit_cves", "time_to_poc.catalog")
        _check_int(exploit_cat, "time_to_poc.catalog.exploit_cves")
        if exploit_cat > union:
            _fail("time_to_poc.catalog.exploit_cves",
                  "cannot exceed union_cves")
        if dated_cat > exploit_cat:
            _fail("time_to_poc.catalog.dated_cves",
                  "cannot exceed exploit_cves (only exploit code is dated)")
    if matched_corpus > union:
        _fail("time_to_poc.catalog.matched_in_corpus",
              "cannot exceed union_cves")
    if dated_cat != dated:
        _fail("time_to_poc.catalog.dated_cves",
              f"must equal hero.matched.dated_cves ({dated}), "
              f"got {dated_cat} (same join, same arithmetic)")


VALIDATORS: dict[str, Callable[[Any], None]] = {
    "time_to_poc.json": _validate_time_to_poc,
}
