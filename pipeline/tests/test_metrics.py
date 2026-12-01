"""Metrics math against the hand-written fixture corpus (no network)."""
from __future__ import annotations

from pipeline import metrics
from pipeline.metrics import (cvss_bucket, epss_bucket, extract_facts,
                              severity_bucket)

from .conftest import GENERATED_AT


# ------------------------------------------------------------ bucket edges

def test_severity_bucket_edges():
    assert severity_bucket(6.9) == "medium"
    assert severity_bucket(7.0) == "high"
    assert severity_bucket(8.9) == "high"
    assert severity_bucket(9.0) == "critical"
    assert severity_bucket(3.9) == "low"
    assert severity_bucket(4.0) == "medium"
    assert severity_bucket(0.0) == "low"
    assert severity_bucket(10.0) == "critical"


def test_cvss_bucket_edges():
    # a base score of exactly 0.0 is "low" and lands in the bottom bucket,
    # which is why that bucket reads "0.0-3.9" (missing scores are the
    # separate "unscored" state, never a bucket)
    assert cvss_bucket(0.0) == "0.0-3.9"
    assert cvss_bucket(3.9) == "0.0-3.9"
    assert cvss_bucket(4.0) == "4.0-6.9"
    assert cvss_bucket(6.9) == "4.0-6.9"
    assert cvss_bucket(7.0) == "7.0-8.9"
    assert cvss_bucket(8.9) == "7.0-8.9"
    assert cvss_bucket(9.0) == "9.0-10.0"


def test_epss_bucket_edges():
    assert epss_bucket(0.0009) == "<0.1%"
    assert epss_bucket(0.001) == "0.1-1%"
    assert epss_bucket(0.0099) == "0.1-1%"
    assert epss_bucket(0.01) == "1-10%"
    # exactly 0.10 is inside the top bucket (lower edge inclusive), which
    # is why that bucket reads ">= 10%" and not ">10%"
    assert epss_bucket(0.1) == "≥10%"
    assert epss_bucket(0.97) == "≥10%"


# -------------------------------------------------------- facts extraction

def test_extract_facts_dual_version_record():
    record = {
        "cveMetadata": {"cveId": "CVE-2024-0001", "state": "PUBLISHED",
                        "assignerShortName": "GitHub_M",
                        "datePublished": "2024-02-14T09:00:00.000Z"},
        "containers": {"cna": {"metrics": [
            {"cvssV4_0": {"baseScore": 9.0}},
            {"cvssV3_1": {"baseScore": 8.9}},
        ]}},
    }
    facts = extract_facts(record)
    assert facts.cna_scores == {"v4": 9.0, "v3": 8.9}
    assert facts.newest_cna_score == 9.0  # newest version wins for blended
    assert facts.effective_score == 9.0
    assert facts.year == 2024


def test_extract_facts_v30_counts_as_v3():
    record = {
        "cveMetadata": {"cveId": "CVE-2024-0004", "state": "PUBLISHED",
                        "datePublished": "2024-07-04T00:00:00.000Z"},
        "containers": {"cna": {"metrics": [{"cvssV3_0": {"baseScore": 5.5}}]}},
    }
    assert extract_facts(record).cna_scores == {"v3": 5.5}


def test_extract_facts_v31_beats_v30_within_family():
    record = {
        "cveMetadata": {"cveId": "CVE-2024-0005", "state": "PUBLISHED"},
        "containers": {"cna": {"metrics": [
            {"cvssV3_0": {"baseScore": 5.0}},
            {"cvssV3_1": {"baseScore": 6.0}},
        ]}},
    }
    assert extract_facts(record).cna_scores == {"v3": 6.0}


def test_extract_facts_year_falls_back_to_cve_id():
    record = {"cveMetadata": {"cveId": "CVE-2025-0001", "state": "PUBLISHED"},
              "containers": {"cna": {}}}
    assert extract_facts(record).year == 2025


def test_effective_score_prefers_cna_over_adp_but_uses_adp_fallback():
    record = {
        "cveMetadata": {"cveId": "CVE-2025-0001", "state": "PUBLISHED"},
        "containers": {
            "cna": {},
            "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 9.9}}]}],
        },
    }
    facts = extract_facts(record)
    assert facts.newest_cna_score is None  # not CNA-scored
    assert facts.effective_score == 9.9    # but scored "anywhere in the record"


def test_extract_facts_ignores_non_cve_documents():
    assert extract_facts({"fetchTime": "2026-07-09"}) is None
    assert extract_facts({"cveMetadata": {"cveId": None}}) is None


# -------------------------------------------- retroactive CVE assignments

def test_extract_facts_keeps_the_reservation_date():
    record = {"cveMetadata": {"cveId": "CVE-2019-25605", "state": "PUBLISHED",
                              "dateReserved": "2026-01-08T17:02:11.000Z",
                              "datePublished": "2026-01-10T09:00:00.000Z"},
              "containers": {"cna": {}}}
    facts = extract_facts(record)
    assert (facts.date_reserved, facts.year) == ("2026-01-08", 2026)


def test_retroactive_means_reserved_two_or_more_years_after_the_id_year():
    retro = metrics.is_retroactive_record
    assert retro("CVE-2019-25605", "2026-01-08")      # VulnCheck backfill
    assert retro("CVE-2023-53001", "2025-03-01")      # exactly two years
    assert not retro("CVE-2024-12345", "2025-01-15")  # January, last year's id
    assert not retro("CVE-2026-0001", "2025-12-02")   # December block, next year
    assert not retro("CVE-2018-1000", "2018-02-01")   # reserved on time, even
    # if published years later: a slow publication is not a backfill
    assert not retro("CVE-2019-25605", None)          # no date, no evidence
    assert not retro("CVE-2019-25605", "")
    assert not retro("not-a-cve", "2026-01-08")


# ---------------------------------------------------- chart 1: severity

def test_severity_series_and_blended_dedup(agg):
    out = metrics.build_severity_inflation(agg, GENERATED_AT,
                                           min_n=1, min_share=0.0)

    v2_2014 = next(r for r in out["series"]["v2"] if r["year"] == 2014)
    assert v2_2014["n"] == 2 and v2_2014["median"] == 5.4
    assert v2_2014["p25"] <= v2_2014["median"] <= v2_2014["p75"]

    # dual-version CVE-2024-0001: v3 series sees 8.9, v4 series sees 9.0 ...
    v3_2024 = next(r for r in out["series"]["v3"] if r["year"] == 2024)
    assert v3_2024["n"] == 2  # 8.9 (dual) + 5.5 (CVE-2024-0004)
    v4_2024 = next(r for r in out["series"]["v4"] if r["year"] == 2024)
    assert v4_2024 == {"year": 2024, "n": 1, "median": 9.0,
                       "p25": 9.0, "p75": 9.0}

    # ... but blended counts it exactly once, with the newest (v4) score.
    blended_2024 = next(r for r in out["blended"] if r["year"] == 2024)
    assert blended_2024["n"] == 2  # 9.0 (newest of dual) + 5.5; unscored absent
    assert blended_2024["pct_high_critical"] == 50.0

    # ADP-only CVE-2025-0001 is NOT CNA-scored: blended 2025 has just 8.9.
    blended_2025 = next(r for r in out["blended"] if r["year"] == 2025)
    assert blended_2025["n"] == 1 and blended_2025["pct_high_critical"] == 100.0


def test_pct_high_critical_edge_at_7(agg):
    out = metrics.build_severity_inflation(agg, GENERATED_AT,
                                           min_n=1, min_share=0.0)
    b2023 = next(r for r in out["blended"] if r["year"] == 2023)
    # scores 9.8, 7.0, 6.9 -> 7.0 counts as high, 6.9 does not.
    assert b2023["n"] == 3 and b2023["pct_high_critical"] == 66.7


def test_headline_baseline_falls_back_when_decade_ago_missing(agg):
    out = metrics.build_severity_inflation(agg, GENERATED_AT,
                                           min_n=1, min_share=0.0)
    assert out["headline"]["latest_year"] == 2025
    assert out["headline"]["pct_high_critical_latest"] == 100.0
    # 2015 has no data: falls back to the earliest blended year (2014, 0%),
    # and the payload names that year explicitly.
    assert out["headline"]["baseline_year"] == 2014
    assert out["headline"]["pct_high_critical_baseline"] == 0.0


def test_headline_ignores_partial_current_year():
    agg = metrics.Aggregator()
    for year, score in ((2024, 6.0), (2025, 7.5), (2026, 9.8)):
        for _ in range(150):
            agg.blended_scores[year].append(score)
        agg.published_by_year[year] = 200
    out = metrics.build_severity_inflation(agg, "2026-07-09T00:00:00Z")
    # 2026 is the generation year -> partial; it plots but never headlines.
    assert [r["year"] for r in out["blended"]] == [2024, 2025, 2026]
    assert out["headline"]["latest_year"] == 2025
    assert out["headline"]["pct_high_critical_latest"] == 100.0  # 7.5 >= 7
    assert out["headline"]["baseline_year"] == 2024


def test_inflation_filters_drop_thin_and_impossible_years():
    agg = metrics.Aggregator()
    for _ in range(150):
        # 150 v4 scores backfilled onto CVEs published 2019 (v4 didn't
        # exist), 150 legitimate ones on 2024 CVEs.
        agg.version_scores["v4"][2019].append(9.0)
        agg.version_scores["v4"][2024].append(7.0)
        agg.blended_scores[2019].append(9.0)
        agg.blended_scores[2024].append(7.0)
    for _ in range(50):  # under min_n=100 -> dropped everywhere
        agg.version_scores["v3"][2020].append(6.0)
        agg.blended_scores[2020].append(6.0)
    agg.published_by_year[2019] = 10000  # 1.5% coverage -> blended dropped
    agg.published_by_year[2020] = 100
    agg.published_by_year[2024] = 300    # 50% coverage -> kept

    out = metrics.build_severity_inflation(agg, GENERATED_AT)  # prod defaults

    assert [r["year"] for r in out["series"]["v4"]] == [2024]  # no 2019
    assert out["series"]["v3"] == []                           # n=50 < 100
    assert [r["year"] for r in out["blended"]] == [2024]
    assert out["headline"]["baseline_year"] == 2024


# ---------------------------------------------------- chart 2: 9.8 flood

def test_flood_buckets_unscored_and_rejected(agg):
    out = metrics.build_nine_eight_flood(agg, GENERATED_AT)
    by_year = {r["year"]: r for r in out["years"]}
    assert by_year[2014] == {"year": 2014, "critical": 0, "high": 0,
                             "medium": 2, "low": 0, "unscored": 0}
    # 2024: 9.0 critical (v4 of dual), 5.5 medium, one unscored;
    # the REJECTED record does not appear at all.
    assert by_year[2024] == {"year": 2024, "critical": 1, "high": 0,
                             "medium": 1, "low": 0, "unscored": 1}
    # ADP-only 9.9 counts as scored ("anywhere in the record"); the one
    # 2025 unscored record is the Linux-kernel fixture (CVE-2025-0200).
    assert by_year[2025]["critical"] == 1 and by_year[2025]["unscored"] == 1
    # gap years are zero-filled and the series is contiguous 2014..2025.
    assert [r["year"] for r in out["years"]] == list(range(2014, 2026))
    assert by_year[2019] == {"year": 2019, "critical": 0, "high": 0,
                             "medium": 0, "low": 0, "unscored": 0}


# ------------------------------------------------------- chart 3: grid/KEV

def test_grid_cells_and_headline(agg, epss, kev):
    out = metrics.build_score_vs_reality(agg, epss.scores, kev.cve_ids,
                                         GENERATED_AT)
    cells = {(c["cvss_bucket"], c["epss_bucket"]): c["n"] for c in out["grid"]}
    assert len(cells) == 16  # every cell present, even empty ones
    assert cells[("9.0-10.0", "0.1-1%")] == 1   # CVE-2023-0001
    assert cells[("9.0-10.0", "≥10%")] == 2     # CVE-2024-0001, CVE-2025-0001
    assert cells[("4.0-6.9", "0.1-1%")] == 1    # CVE-2023-0003 (epss 0.001 edge)
    assert cells[("7.0-8.9", "<0.1%")] == 1     # CVE-2023-0002
    assert cells[("4.0-6.9", "1-10%")] == 1     # CVE-2014-0001
    assert sum(cells.values()) == 6  # unknown EPSS CVE ignored

    # criticals with EPSS: 9.8@0.005, 9.0@0.97, 9.9@0.5 -> 1 of 3 below 1%.
    assert out["headline"] == {"pct_critical_epss_below_1pct": 33.3,
                               "n_critical_with_epss": 3}


def test_kev_cut(agg, epss, kev):
    out = metrics.build_score_vs_reality(agg, epss.scores, kev.cve_ids,
                                         GENERATED_AT)
    # total counts KEV entries WITH an in-record score (the share's real
    # denominator): the fixture's unscored KEV entry is excluded, so the
    # stat can never be silently diluted by scoreless entries.
    assert out["kev"]["total"] == 2
    assert out["kev"]["below_high"] == 1  # CVE-2023-0003 at 6.9
    assert out["kev"]["pct_below_high"] == 50.0
    dist = {d["bucket"]: d["n"] for d in out["kev"]["cvss_distribution"]}
    # the unscored KEV entry is not in the distribution
    assert dist == {"0.0-3.9": 0, "4.0-6.9": 1, "7.0-8.9": 0, "9.0-10.0": 1}


# ------------------------------------------------- chart 5: CNA leaderboard

def test_cna_leaderboard_window_min_cves_and_sort(agg):
    out = metrics.build_cna_leaderboard(agg, GENERATED_AT, min_cves=1)
    assert out["window_years"] == 3 and out["min_cves"] == 1
    # window = 2023-2025; mitre has no *scored* CVE there -> excluded.
    assert [c["cna"] for c in out["cnas"]] == ["GitHub_M", "VendorX"]

    github = out["cnas"][0]
    assert github["n"] == 2  # 6.9 (2023) + 9.0 (2024, newest of dual)
    assert github["pct_geq_9"] == 50.0 and github["pct_geq_7"] == 50.0

    vendorx = out["cnas"][1]
    assert vendorx["n"] == 4  # 9.8, 7.0 (2023), 5.5 (2024), 8.9 (2025)
    assert vendorx["avg_cvss"] == 7.8
    assert vendorx["pct_geq_9"] == 25.0 and vendorx["pct_geq_7"] == 75.0


def test_cna_leaderboard_min_cves_threshold(agg):
    out = metrics.build_cna_leaderboard(agg, GENERATED_AT, min_cves=3)
    assert [c["cna"] for c in out["cnas"]] == ["VendorX"]  # only one with >=3
    out = metrics.build_cna_leaderboard(agg, GENERATED_AT, min_cves=100)
    assert out["cnas"] == []


# --------------------------------------------------- chart 6: volume curve

def test_volume_curve_counts_rejected_by_publication_year(agg):
    out = metrics.build_volume_curve(agg, GENERATED_AT)
    by_year = {r["year"]: r for r in out["years"]}
    assert by_year[2014] == {"year": 2014, "published": 2, "rejected": 0}
    assert by_year[2024] == {"year": 2024, "published": 3, "rejected": 1}
    assert by_year[2025] == {"year": 2025, "published": 3, "rejected": 0}
    assert by_year[2020] == {"year": 2020, "published": 0, "rejected": 0}


def test_never_published_rejection_is_not_counted_under_its_id_year():
    """A REJECTED record with no datePublished is a withdrawn RESERVATION.

    It was never published, so it has no publication year to be counted
    under, and its CVE-ID year is only the vintage the ID was reserved in —
    usually years before the rejection. Counting it there made every closed
    year ratchet upward forever as MITRE cleared stale reservations, which
    is what broke the rejection-share claim on 2026-08-28. This path had no
    test at all, which is how it shipped.
    """
    agg = _agg_2026(
        # Shipped in 2023, later withdrawn: a real rejection, counts in 2023.
        metrics.CveFacts("CVE-2023-0001", "REJECTED", 2023, "acme",
                         date_published="2023-05-01"),
        # A CVE-2023-* ID reserved and never used, withdrawn in 2026. Must
        # NOT land on 2023 — or on any other year.
        metrics.CveFacts("CVE-2023-0002", "REJECTED", 2023, "acme"),
        # Untouched control.
        metrics.CveFacts("CVE-2023-0003", "PUBLISHED", 2023, "acme",
                         date_published="2023-06-01"),
    )

    # Counted in both places a rejection is read: the volume curve reads
    # rejected_by_year, the rejection leaderboard reads cna_year_rejected.
    # The original defect landed in BOTH, so pin BOTH.
    assert agg.rejected_by_year[2023] == 1
    assert agg.cna_year_rejected[2023]["acme"] == 1
    # The reservation is not smuggled onto the published side either.
    assert agg.published_by_year[2023] == 1

    # Dropped, not lost: every REJECTED record is either counted under a
    # publication year or tallied as a withdrawn reservation, never both and
    # never neither. This is the assertion that fails on ANY future path
    # that loses or double-counts a rejection — not just the ID-year
    # fallback that caused the 2026-08-28 failure.
    assert agg.withdrawn_reservations == 1
    assert sum(agg.rejected_by_year.values()) + agg.withdrawn_reservations == 2


# --------------------------------------------------------- pace projection

def _agg_2026(*facts_list) -> metrics.Aggregator:
    """Aggregator holding only hand-built facts (current-year scenarios)."""
    agg = metrics.Aggregator()
    for facts in facts_list:
        agg.add(facts)
    return agg


def test_year_elapsed_mid_year_and_leap_year():
    # 2026-07-02 is day 183 of a 365-day year.
    assert metrics.year_elapsed("2026-07-02T00:00:00Z") == 183 / 365
    # 2024 is a leap year: Feb 29 exists and the divisor is 366.
    assert metrics.year_elapsed("2024-02-29T12:34:56Z") == 60 / 366
    # Dec 31 means the whole year has elapsed, leap or not.
    assert metrics.year_elapsed("2025-12-31T23:59:59Z") == 1.0
    assert metrics.year_elapsed("2024-12-31T00:00:00Z") == 1.0


def test_pace_projection_mid_year_math():
    # 1000 records by day 183 of 365 -> round(1000 * 365 / 183) = 1995.
    assert metrics.pace_projection(1000, "2026-07-02T00:00:00Z") == 1995
    # A full year elapsed paces to the count itself.
    assert metrics.pace_projection(42, "2026-12-31T00:00:00Z") == 42


def test_pace_projection_leap_year_divisor():
    # 60 events by day 60: a leap year paces to 366, a common year to 365.
    assert metrics.pace_projection(60, "2024-02-29T00:00:00Z") == 366
    assert metrics.pace_projection(60, "2023-03-01T00:00:00Z") == 365


def test_pace_projection_threshold_cutoff():
    # Day 45 of 365 = 0.1233 elapsed, below the 0.125 floor -> no number.
    assert metrics.pace_projection(100, "2026-02-14T23:59:59Z") is None
    # One day later clears the floor (46/365 = 0.126).
    assert metrics.pace_projection(100, "2026-02-15T00:00:00Z") == 793


def test_pace_projection_zero_count_is_none():
    assert metrics.pace_projection(0, "2026-07-02T00:00:00Z") is None


def test_volume_curve_projection_present_for_current_year():
    agg = _agg_2026(
        *[metrics.CveFacts(f"CVE-2026-{i:04d}", "PUBLISHED", 2026, "a")
          for i in range(10)],
        metrics.CveFacts("CVE-2026-9999", "REJECTED", 2026, "a",
                         date_published="2026-01-01"))
    out = metrics.build_volume_curve(agg, GENERATED_AT)
    # GENERATED_AT is 2026-07-09 = day 190 of 365 -> elapsed 0.521 (3 dp);
    # published 10 -> round(10 / (190/365)) = 19; rejected 1 -> 2.
    assert out["projection"] == {"year": 2026, "published": 19,
                                 "rejected": 2, "elapsed": 0.521}


def test_volume_curve_projection_rejected_paces_to_zero():
    agg = _agg_2026(metrics.CveFacts("CVE-2026-0001", "PUBLISHED", 2026, "a"))
    out = metrics.build_volume_curve(agg, GENERATED_AT)
    assert out["projection"]["published"] == 2  # round(1 / 0.5205...)
    assert out["projection"]["rejected"] == 0


def test_volume_curve_projection_absent_without_current_year_records(agg):
    # The fixture corpus ends in 2025; nothing to pace in 2026.
    out = metrics.build_volume_curve(agg, GENERATED_AT)
    assert "projection" not in out


def test_volume_curve_projection_absent_below_threshold():
    agg = _agg_2026(metrics.CveFacts("CVE-2026-0001", "PUBLISHED", 2026, "a"))
    out = metrics.build_volume_curve(agg, "2026-02-01T00:00:00Z")
    assert "projection" not in out


def test_flood_projection_totals_published_including_unscored():
    agg = _agg_2026(
        metrics.CveFacts("CVE-2026-0001", "PUBLISHED", 2026, "a",
                         cna_scores={"v3": 9.8}),
        metrics.CveFacts("CVE-2026-0002", "PUBLISHED", 2026, "a"),  # unscored
        metrics.CveFacts("CVE-2026-0003", "REJECTED", 2026, "a"))
    out = metrics.build_nine_eight_flood(agg, GENERATED_AT)
    # Total paced = published only (2: one critical + one unscored), the
    # rejected record never counts -> round(2 / (190/365)) = 4.
    assert out["projection"] == {"year": 2026, "total": 4, "elapsed": 0.521}


def test_flood_projection_absent_without_current_year_records(agg):
    out = metrics.build_nine_eight_flood(agg, GENERATED_AT)
    assert "projection" not in out


def test_flood_record_era_marks_first_year_at_threshold():
    # 2024: 1 scored of 20 (5%, below), 2025: 2 scored of 20 (10%, at
    # threshold) -> the marker lands on 2025, the FIRST qualifying year.
    facts = []
    for year, scored in ((2024, 1), (2025, 2)):
        for i in range(scored):
            facts.append(metrics.CveFacts(f"CVE-{year}-1{i:03}", "PUBLISHED",
                                          year, "a", cna_scores={"v3": 8.0}))
        for i in range(20 - scored):
            facts.append(metrics.CveFacts(f"CVE-{year}-2{i:03}", "PUBLISHED",
                                          year, "a"))
    out = metrics.build_nine_eight_flood(_agg_2026(*facts), GENERATED_AT)
    assert out["record_era"] == {"year": 2025,
                                 "min_share": metrics.RECORD_ERA_MIN_SHARE}


def test_flood_record_era_absent_when_never_reached():
    facts = [metrics.CveFacts(f"CVE-2025-0{i:03}", "PUBLISHED", 2025, "a")
             for i in range(15)]
    out = metrics.build_nine_eight_flood(_agg_2026(*facts), GENERATED_AT)
    assert "record_era" not in out


# --------------------------------------------------------- chart 4 helpers

def test_backlog_row_and_nvd_decay():
    statuses = {"Received": 290, "Awaiting Analysis": 30412,
                "Undergoing Analysis": 400, "Analyzed": 200000}
    row = metrics.backlog_row(statuses, "2026-07-09")
    assert row == {"date": "2026-07-09", "backlog_total": 31102,
                   "awaiting_analysis": 30412, "undergoing_analysis": 400,
                   "received": 290}
    out = metrics.build_nvd_decay(statuses, [row], GENERATED_AT)
    assert out["current"]["backlog_total"] == 31102
    assert out["current"]["statuses"][0] == {"status": "Analyzed", "n": 200000}
    assert out["history"] == [{"date": "2026-07-09", "backlog_total": 31102,
                               "awaiting_analysis": 30412}]
