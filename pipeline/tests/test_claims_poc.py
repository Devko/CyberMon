"""Claims audit for the Time-to-PoC copy (test_claims_breach.py pattern).

Each entry quotes site/js/editorial.js VERBATIM (test_claims_anchors.py
enforces the anchor) and asserts the committed number still sits in a range
where the sentence stays true. Ranges are calibrated from the live fetch of
2026-07-21 (median gap 2025: -12 days; KEV trend preempted 80.7% of 228;
coverage 2025: critical 8.3% vs medium 1.0%; union 29,360 CVEs of 367,886
records) and deliberately tolerant — nightly drift must not trip them, only
a claim becoming untrue should. When one fails, fix the copy AND this test
together, or fix the pipeline; never silence the test.

Skips itself when site/data holds sample data or the file is missing (the
file first appears after the module's first nightly run).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from . import claims_support

DATA_DIR = claims_support.DATA_DIR

_meta_path = DATA_DIR / "meta.json"
if not _meta_path.exists():
    pytest.skip(
        "site/data/meta.json missing — no committed data to audit",
        allow_module_level=True,
    )
_META = json.loads(_meta_path.read_text("utf-8"))
if _META.get("sample") is True:
    pytest.skip(
        "site/data holds sample data — claims audit only judges real data",
        allow_module_level=True,
    )

GENERATION_YEAR = claims_support.GENERATION_YEAR


def load(name: str) -> dict:
    path = DATA_DIR / name
    if not path.exists():
        pytest.skip(f"{name} missing — nothing to audit")
    return claims_support.read_json(path)


# --------------------------------------------------------------------------
# Claim checks (verbatim copy in the comments — grep it in editorial.js).
# --------------------------------------------------------------------------


def _require_exploit_dated_clock(d: dict) -> None:
    # Editions before 2026-09-21 dated the clock with Metasploit disclosure
    # dates as well; the claims below describe the Exploit-DB-dated clock
    # and have nothing to judge on the older mixed one.
    if "exploit_cves" not in d.get("catalog", {}):
        pytest.skip("edition predates the Exploit-DB-only clock")


def check_median_within_a_month_of_zero_2005_2020(d: dict) -> None:
    _require_exploit_dated_clock(d)
    # editorial.js (exploits.html hero): "From the mid-2000s through 2020
    # the median sat within a month of zero, and in most of those years it
    # was negative". (Exploit-DB-dated clock, 2026-09-21: 2005-2020 medians
    # run -28 to +1 days, 13 of 16 negative or zero.)
    span = [r for r in d["hero"]["years"] if 2005 <= r["year"] <= 2020]
    assert len(span) >= 12, "the 2005-2020 span is not charted"
    worst = max(abs(r["median_days"]) for r in span)
    assert worst <= 31, (
        f"'within a month of zero' needs every 2005-2020 median inside "
        f"+/-31 days; the worst year is {worst} days out"
    )
    negative = sum(1 for r in span if r["median_days"] < 0)
    assert negative > len(span) / 2, (
        f"'in most of those years it was negative' vs {negative} of "
        f"{len(span)} years negative"
    )


# A current-year cohort starts January with a handful of CVEs and is
# right-censored all year (a CVE published in March has had months, not
# years, to attract code), so its median is held to the copy only once the
# cohort is as large as the smallest one the copy describes ("one to three
# hundred CVEs each"). 2026 passed 100 dated CVEs in the autumn (119 on
# 2026-10-03).
CURRENT_COHORT_MIN_N = 100


def _judged_medians(d: dict) -> dict[int, float]:
    return {r["year"]: r["median_days"] for r in d["hero"]["years"]
            if claims_support.judged(r["year"], r["n"],
                                     min_n=CURRENT_COHORT_MIN_N)}


def check_after_the_record_since_2022(d: dict) -> None:
    _require_exploit_dated_clock(d)
    # editorial.js (exploits.html hero): headline "Since 2022, the median
    # first public exploit has come after the CVE record." Every judged
    # median since 2022 above zero. (2026-12-01, retroactive ids left out:
    # 2022-2026 medians 7, 20, 132.5, 8, 37.5 days; 2021 sits at 1.)
    # Until 2026-12-01 the headline said "two weeks or more" and the caption
    # "Since 2021 the median has been positive" (10-03: 2021-2026 at 8, 20,
    # 15.5, 166.5, 38, 41). Exploit-DB's 2026-11-23 batch linked about
    # 2,800 CVEs; the ones with on-time ids put 2022 at 7 and 2025 at 8
    # days, and 2021 at 1.
    medians = _judged_medians(d)
    since_2022 = {y: m for y, m in medians.items() if y >= 2022}
    assert len([y for y in since_2022 if y < GENERATION_YEAR]) >= 4, (
        f"too few complete years since 2022 to judge: {sorted(since_2022)}")
    for y, m in sorted(since_2022.items()):
        claims_support.record(m, lo=0, unit="days", note=str(y))
    assert all(m > 0 for m in since_2022.values()), (
        f"'Since 2022, the median first public exploit has come after the "
        f"CVE record' needs every judged median since 2022 above zero; data "
        f"says {sorted(since_2022.items())}")


def check_only_2024_above_three_months(d: dict) -> None:
    _require_exploit_dated_clock(d)
    # editorial.js (exploits.html hero): "Only the 2024 cohort has a median
    # above three months." (2026-10-03: 2024 at 166.5 days; every other
    # charted year at 41 days or less, the pre-2003 years deeply negative.)
    above = sorted(y for y, m in _judged_medians(d).items() if m > 90)
    assert above == [2024], (
        f"'Only the 2024 cohort has a median above three months' vs the "
        f"years above 90 days: {above}")


def check_early_records_catalogued_an_arsenal(d: dict) -> None:
    # editorial.js (exploits.html hero): "early CVE records were
    # cataloguing an arsenal that already existed". (Live fetch 2026-07:
    # 1999-2002 medians run -800 to -88 days, 96-98% negative.)
    early = [r for r in d["hero"]["years"] if r["year"] <= 2002]
    if not early:
        pytest.skip("no pre-2003 years survive the min-n gate")
    assert all(r["median_days"] < 0 for r in early), (
        f"'cataloguing an arsenal that already existed' needs every "
        f"charted pre-2003 median negative; data says "
        f"{[(r['year'], r['median_days']) for r in early]}"
    )


def check_about_half_kev_preempted(d: dict) -> None:
    _require_exploit_dated_clock(d)
    # editorial.js (exploits.html #2): headline "public code preceded about
    # half of KEV listings with a dated exploit". (2026-09-29: 55.4% of 121;
    # 2026-10-03: 54.5% of 123; 2026-11-04: 56.2% of 128. Late Exploit-DB
    # entries for listed CVEs count as code after the listing.) The caption
    # repeated it ("about half of the listings with a dated PoC …") until
    # 2026-11-04.
    pct = d["kev_preempt"]["trend"]["pct_preempted"]
    n = d["kev_preempt"]["trend"]["with_poc_date"]
    claims_support.record(pct, lo=40, hi=60, unit="%",
                          note=f"of {n} listings with a dated exploit")
    assert 40 <= pct <= 60, (
        f"'about half of KEV listings with a dated exploit' claims 40-60%; "
        f"data says {pct}% (over {n} entries)"
    )


def check_seeding_code_almost_always_first(d: dict) -> None:
    # editorial.js (exploits.html #2 caption): the 2021–22 seeding years
    # imported years-old CVEs, "and their exploit code, where dated, almost
    # always came first". (2026-11-04: 318 of 329, 96.7%; 2021 97.2%, 2022
    # 96.4%.) Held to nine in ten, pooled and for each seeding year.
    kp = d["kev_preempt"]
    cutoff = int(str(kp["cutoff"])[:4])
    seeding = kp["seeding"]
    assert seeding["with_poc_date"] > 0, "no dated seeding-era entries"
    assert seeding["pct_preempted"] >= 90, (
        f"'almost always came first' vs {seeding['pct_preempted']}% of "
        f"{seeding['with_poc_date']} seeding-era entries")
    off = [(r["year"], r["pct_preempted"]) for r in kp["years"]
           if r["year"] < cutoff and r["pct_preempted"] < 90]
    assert not off, f"'almost always came first' vs seeding years {off}"


def check_quarter_of_catalog_matched(d: dict) -> None:
    # editorial.js (exploits.html #2 methodology): "entries with a dated
    # PoC, roughly a quarter of the catalog". (Live 2026-09-22: 26.2% on the
    # Exploit-DB-only clock; the old mixed clock read 38.8%.)
    kp = d["kev_preempt"]
    with_poc = kp["trend"]["with_poc_date"] + kp["seeding"]["with_poc_date"]
    share = 100.0 * with_poc / kp["total_kev"]
    assert 20 <= share <= 32, (
        f"'roughly a quarter of the catalog' claims ~25%; data says "
        f"{share:.1f}% ({with_poc} of {kp['total_kev']})"
    )


def _coverage_pct(row: dict) -> float:
    # The published pct is rounded to 0.1; the counts are exact.
    return 100.0 * row["with_poc"] / row["total"]


def check_overwhelming_majority_uncovered(d: dict) -> None:
    # editorial.js (exploits.html #3): "In every bucket the overwhelming
    # majority of records have no tracked public exploit code". (Live
    # 2026-07: 1.9% of the 2025 window covered; 2026-11-04: 1.0% overall,
    # critical the highest bucket at 5.0%.) Held to 15% coverage overall
    # and, since 2026-11-04, in every charted bucket.
    cov = d["coverage"]
    rows = cov["buckets"] + [cov["unscored"]]
    total = sum(r["total"] for r in rows)
    covered = sum(r["with_poc"] for r in rows)
    assert total > 0
    share = 100.0 * covered / total
    assert share <= 15, (
        f"'the overwhelming majority of records have no tracked public "
        f"exploit code' needs window coverage well under half; "
        f"data says {share:.1f}%"
    )
    high = [(r["bucket"], round(_coverage_pct(r), 2)) for r in cov["buckets"]
            if _coverage_pct(r) > 15]
    assert not high, f"'In every bucket the overwhelming majority' vs {high}"


def check_criticals_several_times_middle(d: dict) -> None:
    # editorial.js (exploits.html #3): "Critical-rated records have it at
    # more than five times the rate of medium-rated records". (Live 2026-07:
    # 8.3% vs 1.0%; 2026-09-23: 5.0% vs 0.3%; 2026-11-04: 5.01% vs 0.30%;
    # 2026-12-01, retroactive ids left out: 3.36% vs 0.36%, x9.4.) Was
    # "more than ten times" until 2026-12-01: retroactive ids made 138 of
    # the 268 critical-rated records with exploit code and 70 of the 152
    # medium-rated ones, so leaving them out lowers the critical bar more.
    # Exact counts, not the published one-decimal pct: the 2026 records
    # give medium about 0.07%, which rounds to 0.1 and would read as 0.0
    # if it fell below 0.05.
    rows = {r["bucket"]: r for r in d["coverage"]["buckets"]}
    critical = rows.get("9.0-10.0")
    medium = rows.get("4.0-6.9")
    assert critical and medium, "both buckets must survive the min-n gate"
    assert medium["with_poc"] > 0, "middle-bucket coverage vanished entirely"
    ratio = _coverage_pct(critical) / _coverage_pct(medium)
    claims_support.record(ratio, lo=5, unit="x")
    assert ratio > 5, (
        f"'more than five times the rate of medium-rated records' needs "
        f"the critical/medium coverage ratio above 5; data says "
        f"{_coverage_pct(critical):.2f}% vs {_coverage_pct(medium):.2f}% "
        f"(x{ratio:.1f})"
    )


def check_highest_for_critical(d: dict) -> None:
    # editorial.js (exploits.html #3): headline "Public exploit code is most
    # common on CVEs rated critical." (The caption repeated it, "It is
    # highest for critical-rated records", until 2026-11-04.) (2026-10-03,
    # 2025 window: critical 5.01%,
    # high 1.15%, medium 0.30%, low 0.25%, unscored 0.03%. The 2026
    # records in the local corpus give 1.22% / 0.25% / 0.07% / 0.12%, so
    # the order holds when the window moves in January.)
    cov = d["coverage"]
    rows = {r["bucket"]: r for r in cov["buckets"]}
    critical = rows.get("9.0-10.0")
    assert critical, "the critical bucket must survive the min-n gate"
    others = {b: _coverage_pct(r) for b, r in rows.items() if b != "9.0-10.0"}
    if cov["unscored"]["total"]:
        others["unscored"] = _coverage_pct(cov["unscored"])
    if others:
        nxt = max(others, key=others.get)
        claims_support.record(_coverage_pct(critical), lo=others[nxt],
                              unit="%", note=f"critical vs {nxt}")
    assert _coverage_pct(critical) > max(others.values()), (
        f"'highest for critical-rated records' vs critical "
        f"{_coverage_pct(critical):.2f}% and {others}")


def check_low_and_medium_below_half_a_percent(d: dict) -> None:
    # editorial.js (exploits.html #3): "below half a percent for low- and
    # medium-rated ones". (2026-10-03, 2025 window: low 4 of 1,603 = 0.25%,
    # medium 72 of 23,720 = 0.30%; the 2026 records in the local corpus
    # give 0.12% and 0.07%.)
    rows = {r["bucket"]: r for r in d["coverage"]["buckets"]}
    for bucket in ("0.0-3.9", "4.0-6.9"):
        assert bucket in rows, f"{bucket} must survive the min-n gate"
        pct = _coverage_pct(rows[bucket])
        assert pct < 0.5, (
            f"'below half a percent for low- and medium-rated ones' vs "
            f"{bucket} at {pct:.2f}%")


def check_few_percent_ever_get_a_poc(d: dict) -> None:
    # editorial.js (exploits.html hero methodology): "only a few percent of
    # records ever get a tracked public exploit". Exploit code only — the
    # union adds Nuclei detection checks, which the page says are not
    # exploits. (2026-09-23: 25,978 of 396,407 = 6.6%.)
    cve_count = _META["sources"]["cvelist"]["cve_count"]
    share = 100.0 * d["catalog"]["exploit_cves"] / cve_count
    assert 0.5 <= share <= 12, (
        f"'only a few percent of records ever get a tracked public "
        f"exploit' claims single digits; data says {share:.1f}% "
        f"({d['catalog']['exploit_cves']} of {cve_count})"
    )


def check_newest_cohorts_are_a_few_hundred(d: dict) -> None:
    _require_exploit_dated_clock(d)
    # editorial.js (exploits.html hero): "The cohorts since 2021 hold one
    # to four hundred CVEs each", against 2,000+ in the late 2000s. Was
    # "one to three hundred" (100-349) until 2026-12-01, when Exploit-DB's
    # 11-23 batch took 2021-2025 from 154-270 CVEs (09-21) to 190-388. The
    # floor stays at 100 because 2026 joins the complete years in January
    # with about 140 (136 on 12-01).
    recent = [r for r in d["hero"]["years"]
              if 2021 <= r["year"] < GENERATION_YEAR]
    assert recent, "no complete years since 2021"
    for r in recent:
        claims_support.record(r["n"], lo=100, hi=450, unit="CVEs",
                              note=str(r["year"]))
    assert all(100 <= r["n"] < 450 for r in recent), (
        f"'one to four hundred CVEs each' vs "
        f"{[(r['year'], r['n']) for r in recent]}"
    )


def check_channel_thinned(d: dict) -> None:
    # editorial.js (exploits.html methodology and ai.html banked
    # methodology): "the dated cohort per year is now well under a fifth of
    # its late-2000s size" — 2,640 (2009) vs 262 (2024).
    by_year = {r["year"]: r["n"] for r in d["hero"]["years"]}
    peak = max(n for y, n in by_year.items() if 2005 <= y <= 2012)
    latest = max(y for y in by_year if y < GENERATION_YEAR)
    assert by_year[latest] <= 0.2 * peak, (
        f"'well under a fifth of its late-2000s size' vs {by_year[latest]} "
        f"in {latest} against a 2005-12 peak of {peak}"
    )


CLAIMS = [
    (
        "one to four hundred CVEs each",
        "time_to_poc.json",
        check_newest_cohorts_are_a_few_hundred,
    ),
    (
        "Since 2022, the median first public exploit has come after the CVE "
        "record.",
        "time_to_poc.json",
        check_after_the_record_since_2022,
    ),
    (
        "Only the 2024 cohort has a median above three months.",
        "time_to_poc.json",
        check_only_2024_above_three_months,
    ),
    (
        "the dated cohort per year is now well under a fifth of its late-2000s size",
        "time_to_poc.json",
        check_channel_thinned,
    ),
    (
        "From the mid-2000s through 2020 the median sat within a month of zero",
        "time_to_poc.json",
        check_median_within_a_month_of_zero_2005_2020,
    ),
    (
        "early CVE records catalogued exploits that already existed",
        "time_to_poc.json",
        check_early_records_catalogued_an_arsenal,
    ),
    (
        "Since 2023, public code preceded about half of KEV listings with a "
        "dated exploit.",
        "time_to_poc.json",
        check_about_half_kev_preempted,
    ),
    (
        "their exploit code, where dated, almost always came first",
        "time_to_poc.json",
        check_seeding_code_almost_always_first,
    ),
    (
        "roughly a quarter of the catalog",
        "time_to_poc.json",
        check_quarter_of_catalog_matched,
    ),
    (
        "In every bucket the overwhelming majority of records have no tracked "
        "public exploit code",
        "time_to_poc.json",
        check_overwhelming_majority_uncovered,
    ),
    (
        "Critical-rated records have it at more than five times the rate of "
        "medium-rated records",
        "time_to_poc.json",
        check_criticals_several_times_middle,
    ),
    (
        "Public exploit code is most common on CVEs rated critical.",
        "time_to_poc.json",
        check_highest_for_critical,
    ),
    (
        "below half a percent for low- and medium-rated ones",
        "time_to_poc.json",
        check_low_and_medium_below_half_a_percent,
    ),
    (
        "only a few percent of records ever get a tracked public exploit",
        "time_to_poc.json",
        check_few_percent_ever_get_a_poc,
    ),
]


@pytest.mark.parametrize(
    ("claim", "filename", "check"),
    CLAIMS,
    ids=[c[2].__name__ for c in CLAIMS],
)
def test_claim_still_true(claim: str, filename: str, check) -> None:
    check(load(filename))
