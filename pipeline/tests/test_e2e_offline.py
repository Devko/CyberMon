"""Offline end-to-end: the full pipeline from fixtures into a temp dir,
every emitted file validated against the contracts. No network."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pipeline import contracts
from pipeline.__main__ import main

ALL_FILES = ["meta.json", "severity_inflation.json", "nine_eight_flood.json",
             "score_vs_reality.json", "nvd_decay.json", "nvd_throughput.json",
             "cna_leaderboard.json",
             "volume_curve.json", "kev_latency.json", "cna_concentration.json",
             "advisory_quality.json", "cwe_distribution.json",
             "kev_ransomware.json", "kev_guards.json", "breach_ledger.json",
             "extortion_ledger.json", "dnssec_adoption.json",
             "epss_report.json", "cve_calendar.json", "rescore_log.json",
             "epss_volatility.json", "kev_changelog.json",
             "cna_roster.json", "time_to_poc.json", "botnet_weather.json",
             "sec_incidents.json",
             "observatory.json",
             "advisory_gap.json", "registry_malware.json",
             "cna_profiles.json",
             "support_windows.json",
             "attack_atlas.json",
             "sigma_coverage.json",
             "oss_maintainers.json",
             "csaf_adoption.json"]


def _load(out: Path, name: str) -> dict:
    return json.loads((out / name).read_text(encoding="utf-8"))


def test_offline_fixtures_run_emits_all_valid_outputs(tmp_path, capsys):
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0

    for name in ALL_FILES:
        assert (tmp_path / name).exists(), f"{name} missing"
        contracts.validate(name, _load(tmp_path, name))

    meta = _load(tmp_path, "meta.json")
    assert meta["sample"] is False  # fixture runs are real pipeline runs
    assert meta["sources"]["cvelist"] == {"release": "fixtures", "cve_count": 12}
    assert meta["sources"]["epss"]["row_count"] == 7
    assert meta["sources"]["kev"]["count"] == 7
    assert meta["sources"]["hibp"]["breach_count"] == 9
    assert meta["sources"]["ransomwhere"]["address_count"] == 6
    assert meta["sources"]["ransomwhere"]["tx_count"] == 8

    decay = _load(tmp_path, "nvd_decay.json")
    assert decay["current"]["backlog_total"] == 31102  # 290 + 30412 + 400
    assert len(decay["history"]) == 1
    assert (tmp_path / "history" / "nvd_backlog.csv").exists()

    # NVD throughput: the fixture prior-state (nvd_state_prev.json) vs the
    # synced fixture state (nvd_state_now.json) exercises one transition
    # of each countable kind; only CVE-2024-0001 has a known since-date,
    # so exactly one queue duration accumulates and (below the threshold)
    # the median stays null.
    throughput = _load(tmp_path, "nvd_throughput.json")
    assert len(throughput["history"]) == 1
    day = throughput["history"][0]
    assert day["received_new"] == 1            # CVE-2025-0100 appeared
    assert day["entered_awaiting"] == 1        # CVE-2025-0101 appeared
    assert day["analyzed_from_awaiting"] == 2  # CVE-2024-0001 + -0005
    assert day["deferred_from_awaiting"] == 1  # CVE-2024-0002
    assert day["resweep"] is False             # last_full_sync unchanged
    assert throughput["queue"]["median_days"] is None
    assert throughput["queue"]["n_known_duration"] == 1
    assert (tmp_path / "history" / "nvd_throughput.csv").exists()
    assert meta["sources"]["nvd"]["throughput_events"] == 5

    # Queue survival: the fixture prior-state carries an exit log started
    # 2025-12-01 (40 logged ends: 24 Analyzed, 10 Deferred, 3 other, 3
    # back to Received) and 32 episodes still awaiting analysis. Tonight
    # CVE-2024-0001 (timed) leaves for Analyzed and joins the log; the
    # untimed exits (CVE-2024-0002, -0005) do not. Run-date dependent
    # values (waits of the open episodes, the horizon) are not pinned.
    survival = throughput["queue_survival"]
    assert survival["log_start"] == "2025-12-01"
    assert survival["exits"] == {"analyzed": 25, "deferred": 10, "other": 3}
    assert survival["censored"] == {"waiting": 32, "requeued": 3}
    assert survival["ready"] is True
    curve = survival["curve"]
    assert curve and curve[0]["day"] == 1 and curve[0]["pct_waiting"] < 100
    assert all(a["pct_waiting"] >= b["pct_waiting"]
               for a, b in zip(curve, curve[1:]))
    assert all(p["at_risk"] >= survival["min_at_risk"] for p in curve)
    assert [c["day"] for c in survival["checkpoints"]][:2] == [7, 30]

    # KEV latency: the 3 original fixture entries join the corpus; the 4
    # guards-module entries (Fortinet/Cisco) deliberately have no fixture
    # CVE records, so they count as unmatched and stay out of every
    # latency stat. The 2021-12-01 entry lands in the launch-backfill
    # cohort, the other two matched ones in the trend stats.
    latency = _load(tmp_path, "kev_latency.json")
    assert latency["matched"] == {"total_kev": 7, "matched_cve": 3,
                                  "unmatched_cve": 4}
    assert latency["launch_backfill"]["n"] == 1
    assert latency["launch_backfill"]["median_days"] == -612.0
    assert [(y["year"], y["n"], y["median_days"])
            for y in latency["latency_by_year"]] == [(2023, 1, 30.0),
                                                     (2024, 1, -2.0)]
    buckets = {b["bucket"]: b["n"] for b in latency["latency_buckets"]}
    assert buckets["before_publish"] == 1 and buckets["8-30d"] == 1
    assert latency["headline"]["latest_year"] == 2024

    # CNA concentration: gap-filled 2014-2025 span, exact fixture counts.
    conc = _load(tmp_path, "cna_concentration.json")
    assert [y["year"] for y in conc["years"]] == list(range(2014, 2026))
    by_year = {y["year"]: y for y in conc["years"]}
    assert by_year[2014]["hhi"] == 10000.0
    assert by_year[2020]["hhi"] == 0.0  # gap year
    assert by_year[2024] == {"year": 2024, "cna_count": 3,
                             "newcomer_count": 0, "top5_share": 100.0,
                             "top10_share": 100.0, "hhi": 3333.3}
    board = conc["rejection_leaderboard"]
    assert board["min_total"] == 1  # offline default, mirrors --min-cves
    assert board["cnas"][0] == {"cna": "mitre", "total": 2, "rejected": 1,
                                "rejected_rate_pct": 50.0}

    # The fixtures carry no current-year records, so none of the four flow
    # charts may emit a pace projection (contracts allow absence).
    for name in ("volume_curve.json", "nine_eight_flood.json",
                 "cna_concentration.json", "breach_ledger.json"):
        assert "projection" not in _load(tmp_path, name), name

    # Time to PoC: 7 CVEs dated by Exploit-DB (the only source that dates
    # the artifact itself), 6 matched in the corpus (CVE-2099-0001 is
    # deliberately absent). Metasploit's disclosure_date never competes:
    # Exploit-DB's 2023-01-10 dates CVE-2023-0001 even though the module
    # says 2023-01-20, and CVE-2012-0002 (a Metasploit exploit module
    # only) is exploit-covered but undated, so the 2014 cohort holds one
    # CVE, not two. KEV: the trend cohort matches two entries, one
    # preempted; the seeding era matches none (its only covered id is an
    # auxiliary module with a placeholder date).
    poc = _load(tmp_path, "time_to_poc.json")
    assert poc["hero"]["matched"] == {"dated_cves": 7, "matched_cves": 6,
                                      "unmatched_cves": 1,
                                      "retroactive_cves": 0}
    assert [(y["year"], y["n"], y["median_days"])
            for y in poc["hero"]["years"]] == [
        (2014, 1, 30.0), (2023, 2, 12.5), (2024, 2, 77.0), (2025, 1, 30.0)]
    assert poc["kev_preempt"]["trend"] == {"with_poc_date": 2,
                                           "preempted": 1,
                                           "pct_preempted": 50.0}
    assert poc["kev_preempt"]["seeding"]["with_poc_date"] == 0
    assert poc["coverage"]["window_year"] == 2025
    # Exploit code and detection templates are tallied apart.
    assert [(b["bucket"], b["with_poc"], b["with_detection"])
            for b in poc["coverage"]["buckets"]] == [
        ("7.0-8.9", 1, 1), ("9.0-10.0", 0, 1)]
    assert poc["catalog"]["union_cves"] == 11
    assert poc["catalog"]["exploit_cves"] == 8
    assert poc["catalog"]["metasploit"] == {
        "modules": 4, "with_cve": 3, "exploit_modules_with_cve": 2,
        "cves": 2, "other_cves": 1, "dated_cves": 0,
        "disclosure_dated_cves": 2}
    assert meta["sources"]["exploitdb"] == {
        "fetched_at": meta["generated_at"], "entry_count": 8, "cve_count": 7}
    assert meta["sources"]["metasploit"] == {
        "fetched_at": meta["generated_at"], "module_count": 4, "cve_count": 2}
    assert meta["sources"]["nuclei"] == {
        "fetched_at": meta["generated_at"], "cve_count": 3}

    # Breach ledger: 4 of the 9 fixture entries are excluded (one per
    # reason; SpamHaul carries both spam and malware flags and counts once,
    # under spam_list); the 2013 launch import stays out of the lag trend.
    ledger = _load(tmp_path, "breach_ledger.json")
    assert ledger["catalog"] == {
        "total": 9, "cohort": 5,
        "excluded": {"fabricated": 1, "spam_list": 1, "malware": 1,
                     "stealer_log": 1}}
    assert ledger["import_era"] == {"added_before": "2014-01-01", "n": 1,
                                    "median_days": 522.0}
    assert [(y["year"], y["n"], y["median_days"])
            for y in ledger["lag_by_year"]] == [(2024, 2, 213.0),
                                                (2025, 2, -8.0)]
    assert [y["year"] for y in ledger["volume_by_year"]] == [2013, 2024, 2025]
    assert ledger["class_shares"]["classes"][0] == "Email addresses"

    # Advisory quality: fixture-mode min_n=1, so every publication year
    # charts; 2024's REJECTED record is excluded from the denominator.
    quality = _load(tmp_path, "advisory_quality.json")
    assert quality["min_n"] == 1
    by_year = {y["year"]: y for y in quality["years"]}
    assert sorted(by_year) == [2014, 2023, 2024, 2025]
    assert by_year[2014]["pct_missing_cwe"] == 100.0
    assert by_year[2024] == {"year": 2024, "n": 3,
                             "missing_cwe": 2, "pct_missing_cwe": 66.7,
                             "missing_cvss": 1, "pct_missing_cvss": 33.3,
                             "missing_affected": 2,
                             "pct_missing_affected": 66.7}

    # CWE distribution: window = last 10 complete years; CWE-79 leads by
    # volume, ties break by CWE number; unmapped CWE-1321 keeps its bare id.
    cwe = _load(tmp_path, "cwe_distribution.json")
    # The window is the ten complete years before the run's own generation
    # year (the offline run stamps the real clock), never a hardcoded pair —
    # a literal 2016–2025 here failed on 2027-01-01 with no data change.
    gen_year = int(_load(tmp_path, "meta.json")["generated_at"][:4])
    assert cwe["window"] == {"start_year": gen_year - 10,
                             "end_year": gen_year - 1}
    assert [t["id"] for t in cwe["top_cwes"]] == \
        ["CWE-79", "CWE-416", "CWE-787", "CWE-1321"]
    assert cwe["top_cwes"][-1]["name"] == "CWE-1321"
    shares_2023 = next(y for y in cwe["years"] if y["year"] == 2023)["shares"]
    assert shares_2023["CWE-79"] == 66.7 and shares_2023["other"] == 0.0

    # DNSSEC adoption: fixture set = XA world + US/CN economy series;
    # the TT snapshot row (512 samples) falls under the min_seen floor.
    dnssec = _load(tmp_path, "dnssec_adoption.json")
    assert dnssec["world"]["latest"]["validating_pc"] == 38.5
    assert [e["cc"] for e in dnssec["economies"]] == ["US", "CN"]
    assert dnssec["spread"]["n_economies"] == 9
    assert meta["sources"]["apnic"]["economy_count"] == 2

    # KEV ransomware: all seven entries dated; the VendorX and FortiOS
    # entries are Known (the 2024-03-30 entry has no
    # knownRansomwareCampaignUse field at all — never counted as Known).
    ransomware = _load(tmp_path, "kev_ransomware.json")
    assert [(y["year"], y["total"], y["known"])
            for y in ransomware["years"]] == [(2021, 1, 0), (2022, 1, 0),
                                              (2023, 3, 2), (2024, 2, 0)]
    assert ransomware["catalog"] == {"total": 7, "known": 2,
                                     "pct_known": 28.6}

    # KEV guards: FortiOS/FortiProxy classify via the wholesale vendor
    # list, Cisco ASA via a product keyword, Cisco IOS XE misses on
    # purpose; the seeding-era 2022 entry charts like any other year.
    guards = _load(tmp_path, "kev_guards.json")
    assert [(y["year"], y["total"], y["security"], y["pct_security"])
            for y in guards["years"]] == [(2021, 1, 0, 0.0),
                                          (2022, 1, 0, 0.0),
                                          (2023, 3, 2, 66.7),
                                          (2024, 2, 1, 50.0)]
    by_vendor = {v["vendor"]: v for v in guards["vendors"]}
    # ties on entries break by casefolded vendor name
    assert [v["vendor"] for v in guards["vendors"]] == \
        ["Cisco", "Fortinet", "GitHub_M", "mitre", "VendorX"]
    assert by_vendor["Fortinet"] == {
        "vendor": "Fortinet", "entries": 2, "dated_entries": 2,
        "security_entries": 2,
        "pct_security": 100.0, "first_added": "2023-06-14",
        "last_added": "2024-05-15", "median_gap_days": 336.0}
    assert by_vendor["Cisco"]["security_entries"] == 1  # ASA yes, IOS XE no
    assert by_vendor["Cisco"]["median_gap_days"] == 549.0
    assert by_vendor["VendorX"]["median_gap_days"] is None  # single entry
    assert guards["ransomware"] == {
        "security": {"total": 3, "known": 1, "pct_known": 33.3},
        "other": {"total": 4, "known": 1, "pct_known": 25.0}}
    assert guards["catalog"]["total"] == 7
    assert guards["catalog"]["security"] == 3
    assert guards["catalog"]["classifier_version"] >= 1

    # EPSS Report Card: the two dated-and-published fixture entries grade
    # (v1-era above 10%, v2-era below 1%); the negative-latency 2024 entry
    # (listed two days before its CVE published) is ungradeable, never a
    # miss; nothing is pending because the fixture envelopes cover every
    # KEV date.
    epss_report = _load(tmp_path, "epss_report.json")
    # 7 KEV fixture entries (the guards module added four): six grade with
    # a day-before score, the 2021-12-01 entry is listed before its CVE
    # published and can have no prior score.
    assert epss_report["catalog"] == {
        "total": 7, "graded": 6,
        "ungradeable": {"pre_epss": 0, "listed_before_publication": 1,
                        "no_prior_score": 0},
        "pending_backfill": 0}
    assert [(y["year"], y["graded"], y["pct_below_1pct"])
            for y in epss_report["grade_by_year"]] == [(2021, 1, 0.0),
                                                       (2022, 1, 100.0),
                                                       (2023, 3, 33.3),
                                                       (2024, 1, 100.0)]
    assert [(m["model"], m["n"])
            for m in epss_report["distribution"]["by_model"]] == \
        [("v1", 1), ("v2", 2), ("v3", 3)]
    assert epss_report["percentiles"]["bottom_half"] == {"n": 2,
                                                         "pct": 33.3}
    assert [e["cve"] for e in epss_report["entries"]] == \
        ["CVE-2023-0003", "CVE-2022-9004", "CVE-2023-0001", "CVE-2023-9001",
         "CVE-2023-9003", "CVE-2024-0002", "CVE-2024-9002"]
    assert meta["sources"]["epss_history"] == {
        "fetched_at": epss_report["generated_at"], "graded": 6,
        "pending_backfill": 0}

    # CVE Calendar: the two old-ID fixture records land in the age buckets;
    # CVE-2024-0001 (2024-02-13) is the corpus's one patch-Tuesday hit; the
    # datePublished-less CVE-2025-0001 joins id_age but not the day tally.
    cal = _load(tmp_path, "cve_calendar.json")
    ages = {y["year"]: y for y in cal["id_age"]["years"]}
    assert ages[2014]["two_plus"] == 1   # CVE-2012-0002, published 2014
    assert ages[2025]["one_year"] == 1   # CVE-2024-0005, published 2025
    # ... and the datePublished-less CVE-2025-0200 (Linux) is same-year
    assert ages[2025]["n"] == 3 and ages[2025]["pct_prior_year"] == 33.3
    assert cal["id_age"]["clamped_negative"] == 0
    wk = {y["year"]: y for y in cal["weekday"]["years"]}
    assert wk[2025]["n"] == 1                       # undated record excluded
    assert wk[2024]["counts"] == [1, 1, 0, 1, 0, 0, 0]  # Mon/Tue/Thu
    pt = {y["year"]: y for y in cal["patch_tuesday"]["years"]}
    assert pt[2024]["on_pt"] == 1 and pt[2023]["on_pt"] == 0
    assert cal["patch_tuesday"]["calendar_pct"] == 3.3

    # Silent Rescores: offline runs are stateless baseline nights — a
    # valid, honestly empty file (the record starts when the state does),
    # plus the header-only committed-log CSV.
    rescores = _load(tmp_path, "rescore_log.json")
    assert rescores["catalog"] == {
        "state_size": 11,  # the corpus's 11 published records; REJECTED out
        "corpus_release": "fixtures",
        "totals": {"rescore": 0, "version_shift": 0,
                   "first_score": 0, "score_removed": 0},
        "events_total": 0, "first_observed": None}
    assert rescores["weeks"] == []
    assert rescores["magnitude"]["buckets"] is None
    assert rescores["cna_board"]["cnas"] == []
    assert (tmp_path / "history" / "rescore_log.csv").exists()
    assert meta["sources"]["rescores"] == {"events_total": 0,
                                           "state_release": "fixtures"}

    # EPSS Volatility: with no committed state, the offline run seeds its
    # prior night from fixtures/epss_volatility_state.json (score_date
    # 2026-07-07) and diffs the EPSS fixture (2026-07-08) into one row: of
    # the 6 CVEs on both nights, 3 probabilities moved (one crossing 0.001,
    # one crossing 0.05) and 5 percentiles moved; CVE-2099-9999 is new
    # tonight and never compared. CVE-2024-0001's 0.04 -> 0.97 jump is the
    # day's single biggest mover.
    evol = _load(tmp_path, "epss_volatility.json")
    assert evol["catalog"]["days_observed"] == 1
    assert evol["catalog"]["trend_days"] == 1
    assert evol["catalog"]["resets_quarantined"] == 0
    assert evol["catalog"]["gaps_quarantined"] == 0
    assert evol["catalog"]["anomalies_quarantined"] == 0
    assert evol["catalog"]["quarantined"] == []
    assert evol["catalog"]["crossed_totals"] == {"lo": 1, "mid": 0, "hi": 1}
    assert evol["catalog"]["first_observed"] == "2026-07-08"
    assert evol["gap"]["prob_moved_pct"] == 50.0   # 3 of 6
    assert evol["gap"]["pct_moved_pct"] == 83.3    # 5 of 6
    assert [(w["week"], w["crossed_lo"], w["crossed_hi"])
            for w in evol["churn"]["weeks"]] == [("2026-W28", 1, 1)]
    assert evol["movers"]["entries"] == [
        {"cve": "CVE-2024-0001", "observed_date": "2026-07-08",
         "old": 0.04, "new": 0.97, "delta": 0.93}]
    assert (tmp_path / "history" / "epss_volatility.csv").exists()
    assert (tmp_path / "history" / "epss_volatility_state.json.gz").exists()
    assert meta["sources"]["epssvol"] == {"score_date": "2026-07-08",
                                          "days_observed": 1}
    # KEV changelog: with no committed state, the offline run seeds its
    # "prior night" from fixtures/kev_changelog_state.json, so the first
    # diff produces the full event mix: 2 additions (excluded from edits),
    # 1 due-date move, 1 ransomware flag flip, 2 text revisions
    # (shortDescription hash + vulnerabilityName), 1 removal.
    changelog = _load(tmp_path, "kev_changelog.json")
    assert changelog["catalog"]["events_total"] == 7
    assert changelog["catalog"]["edits_total"] == 5
    assert changelog["catalog"]["additions_excluded"] == 2
    assert changelog["catalog"]["entries"] == 7
    assert changelog["catalog"]["first_observed"] == "2026-07-01"
    assert len(changelog["months"]) == 1
    assert changelog["months"][0]["due_date"] == 1
    assert changelog["months"][0]["ransomware_flag"] == 1
    assert changelog["months"][0]["text"] == 2
    assert changelog["months"][0]["removed"] == 1
    assert changelog["flips"]["total"] == 1
    assert changelog["flips"]["lag"]["n"] == 1  # fixture min_n = 1
    assert changelog["board"]["removals"][0]["cve"] == "CVE-2020-5555"
    assert (tmp_path / "history" / "kev_state.json").exists()
    assert (tmp_path / "history" / "kev_changelog.csv").exists()
    assert meta["sources"]["kev_changelog"]["events_total"] == 7

    # CNA roster: with no committed state, the offline run seeds its "prior
    # snapshot" from fixtures/cna_roster_state.json (7 orgs), so the diff
    # against the 8-org fixture roster yields 2 onboardings (curl, hackerone),
    # 1 departure (oldvendor), 1 scope change (python). Composition is real
    # from day one; the size series gains a second point (7 -> 8).
    roster = _load(tmp_path, "cna_roster.json")
    assert roster["roster_mix"]["total"] == 8
    assert roster["roster_mix"]["by_type"][0] == {"label": "Vendor", "n": 4}
    assert roster["roster_flux"]["totals"] == {"onboarded": 2, "departed": 1,
                                               "renamed": 0,
                                               "scope_changed": 1}
    assert roster["roster_flux"]["events_total"] == 4
    assert roster["roster_size"]["net_change"] == 1  # 7 -> 8
    assert roster["headline"]["top_type"] == "Vendor"
    assert (tmp_path / "history" / "cna_roster_state.json").exists()
    assert (tmp_path / "history" / "cna_roster.csv").exists()
    assert meta["sources"]["roster"] == {"fetched_at": meta["generated_at"],
                                         "org_count": 8, "events_total": 4}

    # Botnet Weather: with no committed history, the offline run seeds two
    # prior days from fixtures/botnet_c2.csv and merges tonight's fixture
    # snapshot (6 listed, 2 online) on top. TrickBot lives only in the
    # seeded record — the series' family union keeps it, tonight's catalog
    # doesn't. The today/age sections read only tonight's snapshot. (Age
    # numbers shift with the run date, so only date-independent facts are
    # asserted: the fixture's 2022-vintage Emotet C2 is always 2+ years
    # old by now, and every listed server has an age.)
    botnet = _load(tmp_path, "botnet_weather.json")
    assert botnet["catalog"]["days_observed"] == 3
    assert botnet["c2_weather"]["first_observed"] == "2026-07-01"
    assert botnet["c2_weather"]["families"] == \
        ["Emotet", "Pikabot", "QakBot", "TrickBot"]
    assert botnet["catalog"]["families"] == ["Emotet", "Pikabot", "QakBot"]
    assert botnet["c2_weather"]["current_listed"] == 6
    assert botnet["c2_weather"]["current_online"] == 2
    assert [f["label"] for f in botnet["c2_today"]["families"]] == \
        ["QakBot", "Pikabot", "Emotet"]
    assert botnet["c2_today"]["countries"][0] == {"label": "DE", "n": 2}
    assert botnet["c2_age"]["n"] == 6
    assert botnet["c2_age"]["oldest_age_days"] >= 730
    assert botnet["c2_age"]["median_age_days"] >= 90
    assert (tmp_path / "history" / "botnet_c2.csv").exists()
    assert meta["sources"]["feodo"] == {"fetched_at": meta["generated_at"],
                                        "listed": 6, "online": 2}

    # Advisory Gap / Registry Malware: the synthetic OSV fixture exports
    # (four ecosystem directories). One GHSA advisory sits in two of them
    # and counts once; the withdrawn one is out.
    gap = _load(tmp_path, "advisory_gap.json")
    assert gap["catalog"]["advisories"] == 8
    assert gap["catalog"]["without_cve"] == 3
    malware = _load(tmp_path, "registry_malware.json")
    assert malware["catalog"]["reports"] == 8
    assert malware["catalog"]["withdrawn"] == 1
    assert meta["sources"]["osv"] == {
        "fetched_at": meta["generated_at"], "ghsa_advisories": 8,
        "mal_reports": 8, "ecosystems": 4, "downloaded": 4,
        "not_modified": 0}

    # Support Windows: the synthetic endoflife.date dump (8 products, one
    # line announced for 2099 and so not yet released). Only date-
    # independent facts: the fixture's announced ends lie in 2099 or in the
    # past, so no line changes state with the run date.
    sw = _load(tmp_path, "support_windows.json")
    assert sw["catalog"]["products"] == 8
    assert sw["catalog"]["lines"] == 23 and sw["catalog"]["unreleased"] == 1
    assert sw["catalog"]["open"] == 2 and sw["catalog"]["ended_undated"] == 1
    assert sw["panel"]["products"] == 4
    assert sw["phases"]["products"] == 2
    assert sw["years"][-1]["year"] == int(meta["generated_at"][:4])
    assert meta["sources"]["eol"] == {
        "fetched_at": meta["generated_at"], "products": 8, "lines": 23,
        "not_modified": False}

    # Open-Source Maintainers: the synthetic fixture universe (three
    # packages per registry, nine repositories) is observed in one night
    # from the recorded responses; the observation cache lands beside the
    # output, never in the live .cache.
    oss = _load(tmp_path, "oss_maintainers.json")
    assert [e["id"] for e in oss["ecosystems"]] == \
        ["npm", "pypi", "crates", "rubygems"]
    assert oss["ecosystems"][0]["single_account"]["n"] == 2
    assert meta["sources"]["oss"] == {
        "fetched_at": meta["generated_at"], "edition": "2026-11",
        "packages": 12, "lookups": 21, "failed": 0,
        "oldest_observation": meta["generated_at"][:10]}
    assert (tmp_path / "history" / "oss_state.json.gz").exists()


    # Machine-Readable Advisories: the fixture lister names five sources;
    # two serve documents (a directory and a ROLIE feed), the others are
    # blocked by robots.txt, refused (403) or empty. The directory lists one
    # path twice and its white feed repeats a listed document.
    csaf = _load(tmp_path, "csaf_adoption.json")
    assert csaf["totals"]["listed"] == 5
    assert csaf["totals"]["measured"] == 2
    assert csaf["totals"]["documents"] == 7
    assert sorted(r["status"] for r in csaf["sources"]) == [
        "denied", "empty", "measured", "measured", "robots"]
    assert meta["sources"]["csaf"]["fetched_at"] == meta["generated_at"]
    assert meta["sources"]["csaf"]["documents"] == 7


    # Extortion ledger: 8 fixture ledger entries collapse to 7 payments (one
    # transaction pays two DemoLocker addresses); the Unlabeled address is
    # never ranked as a family; quarters are contiguous 2022Q1..2026Q1.
    ledger = _load(tmp_path, "extortion_ledger.json")
    assert ledger["catalog"] == {"addresses": 6, "families": 2,
                                 "transactions": 8, "payments": 7,
                                 "total_usd": 121000}
    assert len(ledger["revenue_by_quarter"]) == 17  # gap-filled quarters
    assert [f["family"] for f in ledger["families"]["top"]] == \
        ["DemoLocker", "PetitEncrypt"]
    assert ledger["families"]["unattributed"] == {"usd": 50000, "payments": 1}
    assert ledger["headline"]["peak_quarter"] == {"year": 2022, "quarter": 3,
                                                  "usd": 50000}


def test_offline_run_emits_record_tags_v4_and_linux_variants(tmp_path,
                                                            capsys):
    """Module 23 (cve_tags.json), the CVSS 4.0 section (cvss_v4.json) and
    the additive without_linux variants, from the fixture corpus: one
    unsupported-when-assigned record (CVE-2024-0001, GitHub_M), one
    disputed record carrying a CNA-private x_ tag too (CVE-2023-0002,
    VendorX), one v3.1+v4.0 record (CVE-2024-0001) and one unscored Linux
    kernel record with no datePublished (CVE-2025-0200)."""
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    for name in ("cve_tags.json", "cvss_v4.json"):
        contracts.validate(name, _load(tmp_path, name))

    tags = _load(tmp_path, "cve_tags.json")
    by_year = {r["year"]: r for r in tags["years"]}
    assert sorted(by_year) == [2023, 2024, 2025]  # first tagged year on
    assert by_year[2023]["counts"]["disputed"] == 1
    assert by_year[2024]["counts"]["unsupported-when-assigned"] == 1
    assert by_year[2024]["published"] == 3
    board = tags["boards"]["unsupported-when-assigned"]
    assert board["cnas"] == [{"cna": "GitHub_M", "n": 1, "share_pct": 100.0,
                              "cna_published": 2, "rate_pct": 50.0}]
    assert tags["severity"]["unsupported-when-assigned"]["tagged"][
        "critical"] == 1  # v4 9.0 is the newest-version score
    assert tags["context"]["private_tags"] == [{"tag": "x_open-source",
                                                "n": 1}]

    v4 = _load(tmp_path, "cvss_v4.json")
    years = {r["year"]: r for r in v4["years"]}
    assert years[2024]["both"] == 1 and years[2024]["v4_cnas"] == 1
    # the Linux record has no CNA score -> neither (and no ADP score)
    assert years[2025]["neither"] == 2 and years[2025]["neither_adp"] == 1
    assert v4["compare"]["n"] == 1 and v4["compare"]["v4_higher"] == 1
    assert v4["compare"]["median_delta"] == 0.1  # 9.0 - 8.9
    assert v4["adopters"]["cnas"][0]["cna"] == "GitHub_M"

    vol = _load(tmp_path, "volume_curve.json")
    full = {r["year"]: r for r in vol["years"]}
    wl = {r["year"]: r for r in vol["without_linux"]["years"]}
    assert vol["without_linux"]["cna"] == "Linux"
    assert full[2025]["published"] - wl[2025]["published"] == 1
    assert full[2024] == wl[2024]
    flood = _load(tmp_path, "nine_eight_flood.json")
    fwl = {r["year"]: r for r in flood["without_linux"]["years"]}
    assert fwl[2025]["unscored"] == 0  # the Linux record was the unscored one
    conc = _load(tmp_path, "cna_concentration.json")
    cwl = {r["year"]: r for r in conc["without_linux"]["years"]}
    assert cwl[2025] == {"year": 2025, "cna_count": 1, "top5_share": 100.0,
                         "top10_share": 100.0, "hhi": 10000.0}


def test_offline_rerun_replaces_todays_history_row(tmp_path, capsys):
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    decay = _load(tmp_path, "nvd_decay.json")
    assert len(decay["history"]) == 1  # same date -> replaced, not duplicated
    throughput = _load(tmp_path, "nvd_throughput.json")
    assert len(throughput["history"]) == 1  # last run per date wins here too
    # the changelog re-diffs against its own committed state: no new events
    changelog = _load(tmp_path, "kev_changelog.json")
    assert changelog["catalog"]["events_total"] == 7  # idempotent re-run
    # EPSS volatility: same EPSS score_date on the re-run -> snapshot guard
    # skips, merge-by-date keeps one row (no double-count)
    evol = _load(tmp_path, "epss_volatility.json")
    assert evol["catalog"]["days_observed"] == 1
    # the roster re-diffs against its own committed state too: no new events,
    # and the same-date size row is replaced rather than duplicated
    roster = _load(tmp_path, "cna_roster.json")
    assert roster["roster_flux"]["events_total"] == 4  # idempotent re-run
    assert len(roster["roster_size"]["series"]) == 2   # 2026-07-01 + today
    # botnet weather merges by date too: tonight's rows replaced, and the
    # committed file (not the fixture seed) is what the re-run reads
    botnet = _load(tmp_path, "botnet_weather.json")
    assert botnet["catalog"]["days_observed"] == 3     # 2 seeded + today


def test_skip_nvd_carries_previous_run_forward(tmp_path, capsys):
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    first = _load(tmp_path, "nvd_decay.json")

    first_throughput = _load(tmp_path, "nvd_throughput.json")
    csv_before = (tmp_path / "history" / "nvd_throughput.csv").read_text()

    assert main(["--offline-fixtures", "--skip-nvd", "--out",
                 str(tmp_path)]) == 0
    carried = _load(tmp_path, "nvd_decay.json")
    contracts.validate("nvd_decay.json", carried)
    assert carried["stale"] is True
    assert carried["current"] == first["current"]
    assert carried["history"] == first["history"]  # no fake extra snapshot

    carried_tp = _load(tmp_path, "nvd_throughput.json")
    contracts.validate("nvd_throughput.json", carried_tp)
    assert carried_tp["stale"] is True
    assert carried_tp["history"] == first_throughput["history"]
    assert carried_tp["queue"] == first_throughput["queue"]
    # the irreplaceable CSV gains no row on a skipped run
    assert (tmp_path / "history" / "nvd_throughput.csv").read_text() \
        == csv_before

    meta = _load(tmp_path, "meta.json")
    assert meta["sources"]["nvd"]["stale"] is True
    assert meta["sources"]["nvd"]["fetched_at"] == first["generated_at"]
    assert "throughput_events" not in meta["sources"]["nvd"]


def test_validation_failure_writes_nothing(tmp_path, capsys, monkeypatch):
    """The append-only history CSV must not be touched by a run that fails
    contract validation — the write happens only after every output passes."""
    def _always_fail(name, obj):
        raise contracts.ContractViolation(f"forced failure for {name}")

    monkeypatch.setattr(contracts, "validate", _always_fail)
    with pytest.raises(contracts.ContractViolation):
        main(["--offline-fixtures", "--out", str(tmp_path)])
    assert not (tmp_path / "history" / "nvd_backlog.csv").exists()
    assert not (tmp_path / "history" / "nvd_throughput.csv").exists()
    assert not (tmp_path / "history" / "kev_changelog.csv").exists()
    assert not (tmp_path / "history" / "kev_state.json").exists()
    assert not (tmp_path / "history" / "epss_volatility.csv").exists()
    assert not (tmp_path / "history" / "epss_volatility_state.json.gz").exists()
    assert not (tmp_path / "history" / "botnet_c2.csv").exists()
    for name in ALL_FILES:
        assert not (tmp_path / name).exists()


def test_skip_epss_report_carries_previous_run_forward(tmp_path, capsys):
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    first = _load(tmp_path, "epss_report.json")

    assert main(["--offline-fixtures", "--skip-epss-report", "--out",
                 str(tmp_path)]) == 0
    carried = _load(tmp_path, "epss_report.json")
    contracts.validate("epss_report.json", carried)
    assert carried["stale"] is True
    assert carried["entries"] == first["entries"]
    assert carried["catalog"] == first["catalog"]

    meta = _load(tmp_path, "meta.json")
    assert meta["sources"]["epss_history"]["stale"] is True
    assert meta["sources"]["epss_history"]["fetched_at"] == \
        first["generated_at"]


def test_skip_epss_report_without_prior_data_omits_outputs(tmp_path, capsys):
    assert main(["--offline-fixtures", "--skip-epss-report", "--out",
                 str(tmp_path)]) == 0
    assert not (tmp_path / "epss_report.json").exists()
    meta = _load(tmp_path, "meta.json")
    contracts.validate("meta.json", meta)
    assert "epss_history" not in meta["sources"]


def test_skip_nvd_without_prior_data_omits_nvd_outputs(tmp_path, capsys):
    assert main(["--offline-fixtures", "--skip-nvd", "--out",
                 str(tmp_path)]) == 0
    assert not (tmp_path / "nvd_decay.json").exists()
    assert not (tmp_path / "nvd_throughput.json").exists()
    meta = _load(tmp_path, "meta.json")
    contracts.validate("meta.json", meta)
    assert "nvd" not in meta["sources"]
    # every non-NVD file is present and valid
    for name in ALL_FILES:
        if name not in ("nvd_decay.json", "nvd_throughput.json"):
            contracts.validate(name, _load(tmp_path, name))


def test_history_rows_share_the_editions_date_across_midnight(tmp_path,
                                                             monkeypatch):
    # The NVD stages run minutes apart; a run that crosses UTC midnight
    # used to sample "today" three separate times. Every history row must
    # carry the edition date of generated_at — sampled once.
    from pipeline import __main__ as cli

    monkeypatch.setattr(cli, "_now_iso", lambda: "2031-12-31T23:59:59Z")
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    assert _load(tmp_path, "meta.json")["generated_at"] == \
        "2031-12-31T23:59:59Z"
    for name in ("nvd_backlog.csv", "nvd_throughput.csv"):
        rows = (tmp_path / "history" / name).read_text("utf-8").splitlines()
        assert rows[-1].startswith("2031-12-31,"), name


def test_osv_outage_carries_both_modules_forward(tmp_path, capsys,
                                                 monkeypatch):
    """One upstream, two modules: an OSV failure carries advisory_gap.json
    and registry_malware.json forward stale (and their meta source), while
    every other module still refreshes."""
    from pipeline import osv_metrics

    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    before = _load(tmp_path, "advisory_gap.json")

    def down(*args, **kwargs):
        raise OSError("HTTP 503")

    monkeypatch.setattr(osv_metrics, "run_stage", down)
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    for name in ("advisory_gap.json", "registry_malware.json"):
        carried = _load(tmp_path, name)
        assert carried["stale"] is True
        contracts.validate(name, carried)
    assert _load(tmp_path, "advisory_gap.json")["catalog"] == \
        before["catalog"]
    meta = _load(tmp_path, "meta.json")
    assert meta["sources"]["osv"]["stale"] is True
    assert meta["sources"]["osv"]["fetched_at"] == before["generated_at"]


def test_offline_run_emits_cna_profiles(tmp_path, capsys):
    """CNA profiles (cna_profiles.json) from the fixture corpus: the window
    is the last five complete years before the edition, the fixture floors
    drop to 1, and the CNA-container counts ignore ADP enrichment."""
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    prof = _load(tmp_path, "cna_profiles.json")
    contracts.validate("cna_profiles.json", prof)
    year = int(prof["generated_at"][:4])
    assert prof["window"] == {"from": year - 5, "to": year - 1, "years": 5}
    assert prof["min_published"] == 1 and prof["min_scored"] == 1
    assert prof["rescore_log"]["rescores"] == 0  # stateless fixture night
    if year == 2026:  # the fixture corpus spans 2014-2025
        rows = {r["cna"]: r for r in prof["cnas"]}
        assert prof["cnas"][0]["cna"] == "VendorX"  # largest first
        assert rows["VendorX"]["counts"] == {"scored": 4, "cwe": 2,
                                             "affected": 3, "kev": 1,
                                             "exploit": 4}
        assert rows["mitre"]["values"]["rejected_pct"] == 50.0
        assert rows["Linux"]["values"]["score_median"] is None
def test_eol_outage_carries_support_windows_forward(tmp_path, capsys,
                                                    monkeypatch):
    """endoflife.date feeds one module: an outage carries
    support_windows.json forward stale (and its meta source), while every
    other module still refreshes."""
    from pipeline import eol_metrics

    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    before = _load(tmp_path, "support_windows.json")

    def down(*args, **kwargs):
        raise OSError("HTTP 503")

    monkeypatch.setattr(eol_metrics, "run_stage", down)
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    carried = _load(tmp_path, "support_windows.json")
    assert carried["stale"] is True
    contracts.validate("support_windows.json", carried)
    assert carried["catalog"] == before["catalog"]
    assert carried["as_of"] == before["as_of"]
    meta = _load(tmp_path, "meta.json")
    assert meta["sources"]["eol"]["stale"] is True
    assert meta["sources"]["eol"]["fetched_at"] == before["generated_at"]
    assert "endoflife.date fetch failed" in capsys.readouterr().err


def test_eol_outage_without_prior_edition_omits_it(tmp_path, capsys,
                                                   monkeypatch):
    """No previous edition to carry: the file and its meta block are
    omitted together, and the run still succeeds."""
    from pipeline import eol_metrics

    def down(*args, **kwargs):
        raise ValueError("endoflife.date: truncated catalogue")

    monkeypatch.setattr(eol_metrics, "run_stage", down)
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    assert not (tmp_path / "support_windows.json").exists()
    assert "eol" not in _load(tmp_path, "meta.json")["sources"]
def test_offline_run_emits_ai_products(tmp_path, capsys):
    """Module 27 (ai_products.json) from the fixture corpus: one AI-product
    record (CVE-2023-0002, first affected entry gradio-app / gradio, CWE-79,
    in Exploit-DB), classified on vendor/product alone; the fixture window
    is widened to reach it."""
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    obj = _load(tmp_path, "ai_products.json")
    contracts.validate("ai_products.json", obj)

    years = {r["year"]: r for r in obj["years"]}
    assert min(years) == 2023  # the first year with an AI-product CVE
    assert years[2023]["ai"] == 1
    assert years[2023]["by_category"]["apps"] == 1
    assert years[2023]["published"] == 3
    # CVE-2023-0003 lists no affected product at all
    assert years[2023]["named"] == 2
    assert obj["products"] == [{
        "key": "gradio", "label": "Gradio", "category": "apps", "n": 1,
        "all_years": 1, "first_year": 2023, "kev": 0, "poc": 1,
        "top_cna": "VendorX", "top_cna_pct": 100.0}]
    assert obj["cwe"]["top"][0]["cwe"] == "CWE-79"
    ex = obj["exploited"]
    assert (ex["n"], ex["kev"], ex["poc"]) == (1, 0, 1)
    assert obj["classifier"]["version"] >= 1
def test_offline_run_emits_detection_rules(tmp_path, capsys):
    """Detection Rules from the fixture rule tree and the two fixture
    ATT&CK bundles, joined to the fixture ATT&CK stage's release dates:
    the unsupported/ and regression_data/ files are left out, the revoked
    T1086 tag follows revoked-by to T1059, a sub-technique tag rolls up,
    and a technique covered only by a deprecated rule is uncovered today."""
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    sigma = _load(tmp_path, "sigma_coverage.json")
    contracts.validate("sigma_coverage.json", sigma)
    cat = sigma["catalog"]
    assert (cat["rules"], cat["active"], cat["deprecated"]) == (8, 6, 2)
    assert cat["technique_tagged"] == 7 and cat["skipped"] == 0
    assert sigma["coverage"]["techniques"] == 5
    assert sigma["coverage"]["covered"] == 4
    assert sigma["coverage"]["pct"] == 80.0
    by_id = {t["id"]: t for t in sigma["techniques"]}
    assert by_id["T1059"]["rules"] == 2           # T1086 tag + flow-list tag
    assert by_id["T1059"]["first_rule"] == "2017-03-01"
    assert by_id["T1595"]["rules"] == 0           # only a deprecated rule
    assert by_id["T1595"]["first_rule"] == "2018-12-01"
    assert [t["id"] for t in sigma["retired_techniques"]] == ["T1005",
                                                              "T1086"]
    assert sigma["attack"]["revoked_to"] == {"T1086": "T1059.001"}
    lag = sigma["lag"]
    assert (lag["n"], lag["before_debut"], lag["within_year"],
            lag["later"], lag["none"]) == (3, 1, 1, 1, 0)
    assert lag["median_days"] == 45 and lag["median_exact"] is True
    years = {y["year"]: y for y in sigma["years"]}
    assert years[2017]["added"] == 2 and years[2019]["deprecated"] == 1
    meta = _load(tmp_path, "meta.json")
    assert meta["sources"]["sigma"] == {
        "fetched_at": meta["generated_at"], "commit": "0" * 40,
        "commit_date": meta["generated_at"][:10], "rules": 8,
        "attack_version": "2.0"}


def test_sigma_outage_carries_detection_rules_forward(tmp_path, capsys,
                                                      monkeypatch):
    """A SigmaHQ (or ATT&CK bundle) failure carries sigma_coverage.json
    and its meta source forward stale; every other module still runs."""
    from pipeline import sigma_metrics
    from pipeline.fetch_sigma import SigmaFetchError

    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    before = _load(tmp_path, "sigma_coverage.json")

    def down(*args, **kwargs):
        raise SigmaFetchError("ls-remote exited 128")

    monkeypatch.setattr(sigma_metrics, "run_stage", down)
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    carried = _load(tmp_path, "sigma_coverage.json")
    assert carried["stale"] is True
    contracts.validate("sigma_coverage.json", carried)
    assert carried["coverage"] == before["coverage"]
    meta = _load(tmp_path, "meta.json")
    assert meta["sources"]["sigma"]["stale"] is True
    assert meta["sources"]["sigma"]["fetched_at"] == before["generated_at"]


def test_invalid_sigma_edition_degrades_instead_of_failing(tmp_path, capsys,
                                                           monkeypatch):
    """An upstream shape the builder did not foresee yields an edition that
    fails its contract: the module carries last night's forward instead
    of aborting the run (and every other module's refresh) at validation."""
    from pipeline import sigma_metrics

    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    real = sigma_metrics.run_stage

    def broken(*args, **kwargs):
        obj, src = real(*args, **kwargs)
        obj["catalog"]["active"] += 1
        return obj, src

    monkeypatch.setattr(sigma_metrics, "run_stage", broken)
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    assert _load(tmp_path, "sigma_coverage.json")["stale"] is True
    assert _load(tmp_path, "meta.json")["sources"]["sigma"]["stale"] is True


def test_sigma_outage_without_prior_edition_omits_it(tmp_path, capsys,
                                                     monkeypatch):
    from pipeline import sigma_metrics

    def down(*args, **kwargs):
        raise ValueError("sigma: only 3 rules parsed")

    monkeypatch.setattr(sigma_metrics, "run_stage", down)
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    assert not (tmp_path / "sigma_coverage.json").exists()
    assert "sigma" not in _load(tmp_path, "meta.json")["sources"]


def test_oss_outage_carries_the_module_forward(tmp_path, capsys,
                                               monkeypatch):
    """Four registries and Scorecard feed only Open-Source Maintainers: a
    failure there carries its previous edition (and meta source) forward
    stale while every other module refreshes."""
    from pipeline import oss_metrics

    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    before = _load(tmp_path, "oss_maintainers.json")

    def down(*args, **kwargs):
        raise OSError("HTTP 503")

    monkeypatch.setattr(oss_metrics, "run_stage", down)
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    carried = _load(tmp_path, "oss_maintainers.json")
    assert carried["stale"] is True
    contracts.validate("oss_maintainers.json", carried)
    assert carried["ecosystems"] == before["ecosystems"]
    meta = _load(tmp_path, "meta.json")
    assert meta["sources"]["oss"]["stale"] is True
    assert meta["sources"]["oss"]["fetched_at"] == before["generated_at"]


def test_oss_partial_coverage_withholds_a_first_edition(tmp_path, capsys):
    """A lost cache with too small a batch cannot cover the universe: with
    no previous edition nothing is invented — no file, no meta source —
    but the lookups made are cached for the next night."""
    assert main(["--offline-fixtures", "--out", str(tmp_path),
                 "--oss-batch", "5"]) == 0
    assert not (tmp_path / "oss_maintainers.json").exists()
    assert "oss" not in _load(tmp_path, "meta.json")["sources"]
    assert (tmp_path / "history" / "oss_state.json.gz").exists()
    # The next nights finish the sweep and publish.
    for _ in range(4):
        assert main(["--offline-fixtures", "--out", str(tmp_path),
                     "--oss-batch", "5"]) == 0
    assert (tmp_path / "oss_maintainers.json").exists()
    assert "stale" not in _load(tmp_path, "oss_maintainers.json")


def test_csaf_lister_outage_carries_the_module_forward(tmp_path, capsys,
                                                      monkeypatch):
    """A BSI CSAF Lister outage carries csaf_adoption.json forward stale
    (and its meta source) while every other module still refreshes."""
    from pipeline import csaf_metrics

    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    before = _load(tmp_path, "csaf_adoption.json")

    def down(*args, **kwargs):
        raise OSError("HTTP 503")

    monkeypatch.setattr(csaf_metrics, "run_stage", down)
    assert main(["--offline-fixtures", "--out", str(tmp_path)]) == 0
    carried = _load(tmp_path, "csaf_adoption.json")
    assert carried["stale"] is True
    contracts.validate("csaf_adoption.json", carried)
    assert carried["totals"] == before["totals"]
    meta = _load(tmp_path, "meta.json")
    assert meta["sources"]["csaf"]["stale"] is True
    assert meta["sources"]["csaf"]["fetched_at"] == before["generated_at"]
