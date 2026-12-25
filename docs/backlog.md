# Module backlog

Candidate monitoring modules, beyond the thirty-one that exist today
(01 CVE Ecosystem, 02 Security Market, 03 KEV Latency, 04 CNA
Concentration, 05 Breach Ledger, 06 Extortion Ledger, 07 ATT&CK Churn,
08 Hygiene Index, 09 Security Products, 10 EPSS Report Card, 11 CVE
Calendar, 12 KEV Changelog, 13 Silent Rescores, 14 Naming Chaos,
15 CWE Top 25, 16 Vulnrichment, 17 EPSS Volatility, 18 CNA Roster,
19 Time to PoC, 20 Botnet Weather, 21 The AI Alibi, 22 AI Credits,
23 Record Tags, 24 Incident Clock, 25 Advisory Gap, 26 Registry Malware —
all live; plus the instruments The Field and the Mutation Observatory).

## Maintenance — open items from the 2026-09-23 content review

The review record is `docs/review-2026-09-23/REVIEW.md`; everything below was
verified and either disclosed in the page copy or left as the owner's call.

- **Charts that close up missed nights** — RESOLVED 2026-11-05. One helper,
  `site/js/gaps.js`, lays every nightly record on its full calendar; a
  missed night is an empty slot (no bar, a broken line) with a "no reading"
  tooltip. Applied to Botnet C2, CNA roster size, EPSS Volatility (gap
  chart: quarantined and missed nights; churn: weeks with no clean night),
  NVD backlog and throughput (the tooltip names the snapshot a comparison
  after missed nights was made against), and the Observatory stream, whose
  file now lists `missed_nights` (from the per-night logs) and the EPSS
  lane's missed and excluded score dates. The methodology copy says so.
- **Advisory Gap malware share.** About 400 of the no-CVE Critical
  advisories are malicious-package notices (GitHub advisory API, 2026-09-23;
  367 npm from 2020). The caption says so in words; tag them in
  `fetch_osv.ghsa_row` (summary / CWE-506) so the share is measured and
  guarded, and the 2020 spike can be split.
- **Market redirects.** Fixed for the three moved articles (`wiki_former`);
  add a fetch-time MediaWiki `redirects=1` check that warns when a mapped
  title becomes a redirect.
- **Feodo Tracker staleness.** The page now says when the counts have not
  moved for a week or more; capture the tracker's "Last updated" stamp or
  the newest `last_online` so the page can date the silence.
- **Observatory dating.** Label KEV/rescore runs after missed nights (and the
  first KEV nightly) as pooled; restamp EPSS events to the run date. Both
  are disclosed in the methodology today.
- **The Field's crossings** count nights the Volatility page quarantines
  (disclosed in the coverage note); drop them in `recent_crossings`.
- **KEV Changelog receipts** count the 2023-12 ransomware step flips as
  edits (disclosed) and cut the top 12 through a tie at 8 edits.
- **Calendar ID age** from `dateReserved` instead of the ID prefix — the
  copy now says the prefix is a label, not a timestamp.
- **Owner's voice** — RESOLVED the same day: the owner asked for no AI slop,
  and the site-wide plain-language pass removed the slogans, the EPSS
  "grade" vocabulary and the metaphors, and gave every page title its
  module name (see the review record).
- **Module names changed 2026-09-23** (reader-facing only; ids, file names,
  data files, pipeline modules and the docstrings/docs that use the old
  names are unchanged): Security Market → Buzzword Attention, Breach Ledger
  → Breach Catalog, Extortion Ledger → Ransom Payments, ATT&CK Churn →
  ATT&CK Releases, Hygiene Index → DNSSEC Validation, Security Products →
  Security Products in KEV, EPSS Report Card → EPSS Before KEV, Silent
  Rescores → CVSS Score Changes, Naming Chaos → Threat Group Aliases, Botnet
  Weather → Botnet C2 Servers, The AI Alibi → AI and PoC Timing,
  Incident Clock → SEC Incident Filings, Advisory Gap → Advisories Without a
  CVE, Registry Malware → Malicious Packages. Nav groups: The CVE machine →
  CVE records, The industry → Industry, Attacker's map → Threats. The
  instruments keep their names (The Field, Mutation Observatory).
- **Dated headlines** (2026-10-03): the weekday and Patch Tuesday headlines
  now say "the latest complete year", so they follow the chart across the
  rollover. Calendar ID age ("From 2021 to 2025, about one in five…") and the
  concentration copy ("from 2023 to 2025 it rose") name their years and stay
  true; refresh them to include 2026 once it completes.
- **Guards that will trip on purpose** (as of the 2026-10-03 audit, which
  replaced the credits lab ceiling of 280 and the vendor exploit-corpus
  "handful" with wording that survives batches):
  - 2027-02-08: `test_claim_reading_is_fresh` (AI Credits' AISLE and
    ZeroPath counters were last read 2026-12-24; re-read them).
  - ADP "more than half" (reworded from "about half" on 2026-11-04) trips at
    two thirds; 56.5% on 2026-12-25.
  - ~2028-03-31: the AI-milestones guard, once 2026 settles (moved from
    2027-01-01 on 2026-12-25; see the year-rollover section).
  - ~autumn 2027: DNSSEC "more than twenty years" to reach every user
    (23.6 years at the current pace).
- **Rehearsal noise, not risk:** `check_last_verified_payment_quarter` fails
  under `CYBERMON_REHEARSE_TINY` because the synthetic 2027 row copies 2024
  Q3's paid quarter forward; a real new year cannot add a paid quarter.
- **Incidents, Record Tags (2026-10-03 audit):** "About a third of Item 1.05
  disclosures have been amended" (19 of 58) drops below its 29% floor at 66
  originals if no amendment arrives (~March 2027; revisit in January).
  "“disputed” is set mostly by one CNA" (82.0%) opens the 2023–27 window at
  ~79.4% and falls below its 75% bar around late 2027. The January
  rehearsals fail `check_unsupported_climbing` and `check_home_blurb` until
  2026's unsupported-when-assigned count passes 2025's 423 (~mid-November);
  383 by 3 October projects to ~460–505 for the year. Rust's no-CVE lead is
  now ranked among ecosystems with 1,000+ advisories, so GitHub Actions
  (14 of 55) no longer trips it.

## Maintenance — retroactive CVE assignments (red nightlies 2026-11-24..12-01)

Every nightly from 2026-11-24 to 12-01 failed the claims audit (nine
claims); nothing deployed. Two causes:

- **Exploit-DB's 2026-11-23 batch** updated 2,920 entries and added 2,841
  CVE links. 1,983 of the linked CVEs are VulnCheck's: ids with an old year
  (CVE-2019-25605) reserved and published in 2025–26 for years-old
  exploits. The 2025 time-to-PoC cohort went from 197 CVEs at +38 days to
  651 at −1,545, and 2026 from 124 at +41 to 1,683 at −2,290. The same
  records inflated 2025 exploit coverage and quadrupled the AI Credits
  baseline's exploit-corpus rate (vendor expected 8.5 → 33.9).
- **Drift:** EPSS scores of 11-25 lifted 11,819 CVEs over 1% under the same
  model label (931 of them from the batch), and Critical-rated CVEs under
  1% fell from 65.5% to 55.6%. The vendor person-credit share reached 56.8%.

**Decision (2026-12-01):** `metrics.is_retroactive_record` — the id was
reserved two or more calendar years after the year it carries
(`RETROACTIVE_RESERVATION_GAP_YEARS`, after `ADP_LEGACY_GAP_YEARS`). Such
records leave the time-to-PoC hero and arming series (counted in
`hero.matched.retroactive_cves`, 2,683 on 12-01), both sides of the
coverage chart (`coverage.retroactive_excluded`, 3,631 in 2025) and the AI
Credits baseline. The test reads only the record's own dates, never the
exploit date. Copy rewritten with guards: exploits headline and home card
("after the CVE record" since 2022, was "two weeks or more"), cohort sizes
("one to four hundred"), critical vs medium coverage ("more than five
times", was ten; now ×9.4), EPSS ("More than half", was "more than six in
ten"), vendor credits ("more than half", was "four or five in ten").

Declined:
- **Keep the hero raw and rewrite the copy around it.** The 2025 and 2026
  medians would then measure a CNA's cataloguing campaign. The arming
  docstring already called such gaps "a cataloguing event, not a fast one".
- **Publication year minus id year ≥ 2** (no new field needed). It also
  drops ~7,750 ids reserved on time and published years later (MITRE, Red
  Hat, IBM; 629 with Exploit-DB entries) and shrinks the 2020 cohort from
  652 to 465. Cutoffs of 3 or 4 let VulnCheck's two-year backfills through:
  2025 median 2–3 days, medium coverage 0.46% against "half a percent".
- **Reserved later than the id year at all (gap ≥ 1).** Catches January
  reservations of last year's ids for December disclosures, weeks apart.
- **An assigner list (VulnCheck).** MITRE, VulDB and the Linux CNA assign
  retroactively too, and a name list goes stale silently.

Thin margins to watch: 2021's median is 1 day (no claim rests on it since
the "Since 2021 … positive" sentence was cut); 2022 sits at 7 and 2025 at 8
days against the "after the record" floor of 0; the 2021 cohort is 388
against the 450 ceiling. Pre-existing, not from this change: the January
rehearsal fails `check_patch_tuesday_multiple` on committed data too.

## Maintenance — red nightlies 2026-12-19..12-24

Two guards tripped as designed; nothing in the pipeline was broken. (The
12-18 morning run was an NVD feed HTTP 524 and cleared on its own.)

- **Calendar ID age methodology**, "(the corpus currently contains none)":
  MediaTek published nine CVE-2027 IDs on 2026-12-18. The copy now states
  only the rule (such an ID counts as age zero) and the guard checks "rare"
  (under 0.1% of charted records).
- **AI Credits claims**, from 12-20: the two live vendor counters passed
  their 45-day limit. Re-read 2026-12-24: AISLE 978 (was 528), ZeroPath 13.

**Reworded ahead of the rollover (2026-12-25).** Two calendar headlines follow
"the latest complete year", and 2026 had outgrown both: Tuesday at 28.1%
("about a quarter", 22–28%) and Patch Tuesday at 3.24x ("two to three
times"). They now say "between a fifth and a third" and "about three times"
(2.5–3.5x), which hold for 2025 (24.5%, 2.97x) and 2026.

**Carousel overflow (2026-12-25).** CISA removed two Ping Identity entries
from KEV, the 10th and 11th removals, and the changelog deck's receipts slide
overflowed by 57px. The slide now drops the oldest removals until it fits and
states how many it shows; the page keeps the full list.

**Decision, Cohere Cyber (2026-12-25).** Cohere acquired AISLE on 2026-11-10
and trades it as Cohere Cyber. The registry's AISLE row now matches that name
too and stays a vendor: it is the same finding service. No published number
moves, because none of the 2025-2027 records in the 2026-12-11 release credits
Cohere (636 credit lines name AISLE).

Declined:
- **Move the row to the LLM labs.** Labs count only when a credit names the
  model, so AISLE's person credits would drop out over a change of owner.
- **Match bare "Cohere".** It names a model maker's employee at most.
- **Rename the row.** Every credit so far, and the vendor's own CVE page, says
  AISLE. Revisit once credits use the new name.

## Maintenance — claims drift (red nightlies 2026-12-09..12-11)

The nightlies of 12-09 15:28, 12-11 01:59 and 12-11 18:39 failed the claims
audit; 12-09 23:42 was an NVD feed HTTP 524 and cleared on its own. Four
guards, reproduced locally from the cve_2026-12-11_1900Z release:

- **AI Credits 02 methodology**, "under two percent": the AI-credited share
  of the baseline reached 1,535 / 76,743 = 2.0002% after rising about half
  a point a month (1.48% on 11-07).
- **CVSS Score Changes 02 headline**, "Most rescores lower the score": Joomla
  raised 22 of its own CVSS 4.0 scores in one night (mostly 5.9 → 8.4),
  so lowered fell to 105 of 223.
- **AI and PoC Timing hero**, "a three-week band around zero": the settled
  2024 like-for-like cohort (n=72) went +11 → +13 → +17 days between 11-21
  and 12-11. Between 12-01 and 12-11 Exploit-DB attached CVE ids to 618 old
  entries and added none; links to existing 2024 CVEs (CVE-2024-22638,
  -25415, -41819 …) move that cohort. 2005–2021 stay between −8 and +4.5.
- **NVD queue median card**: a guard bug. `median_days` uses the unrounded
  Kaplan–Meier survival, the curve publishes it rounded to 0.1, and day 36
  (survival just above 0.5) read 50.0 against a day-37 median.

**Decision (2026-12-11):** the credits sentence states the measured share
(`{aiShare}`, filled by credits_profile.js) instead of a bound. The rescore
headline keeps only magnitude ("Most rescores move the score by less than
two points", 160 of 223). The hero now says 2005–2021 sit within ten days
of disclosure and every settled year since sits after it, within four
weeks; the page's own inflection verdict for that clock is "decelerated".
The attention methodology's "less than two weeks" became "three weeks"
pre-emptively: with 2024 at +17 the 2022–2024 window spans 11.5 days. The
median guard checks what rounding allows instead of an exact match.

Declined:
- **Widen the band to four weeks.** 25 days against 28, on a cohort that
  moved six days in a month.
- **Round `median_days` to agree with the rounded curve.** The unrounded
  first step at or below 0.5 is the Kaplan–Meier median; the curve's
  rounding is display precision.
- **Filter Exploit-DB link backfills out of settled cohorts.** Links to a
  CVE's own era are the data the clock measures. Open question instead:
  the 365-day `ARMING_INGESTION_ALLOWANCE_DAYS` assumes a cohort stops
  changing once settled, and Exploit-DB's back-linking breaks that for thin
  recent cohorts. A minimum n for settled years is one option.

Thin margins to watch: 2009 at −8 against the ten-day bound (n=1,712,
stable); 2022 at +5.5 against the "after disclosure" floor of 0; the
attention window at 11.5 days against 21; 2024 at +17 against 28.

## Maintenance — one upstream outage costs the whole night — RESOLVED

Filed and fixed 2026-08-30, after abuse.ch served `503 certificate has expired`
for `feodotracker.abuse.ch/downloads/ipblocklist.json` and took the entire
refresh down 74 seconds in. All twenty-one modules went stale because one
blocklist was unreachable; the endpoint was healthy again by morning, and the
site had sat three days behind over an outage that fixed itself.

The loud-failure policy is **unchanged and was never the problem**.
`fetch_feodo.py`, `fetch_dnssec.py`, `fetch_epss.py` and `fetch_cna_roster.py`
all state the rule — a broken source must break the run, no carry-forward,
nothing stale ever deploys. GDELT remains the one sanctioned exception. Silent
carry-forward for blocklists was considered and rejected: the invariant is worth
more than one night of freshness.

The actual defect was arithmetic. `_get_with_retry` allows 3 attempts at 15s/30s
backoff — about 45 seconds of patience — against an expired origin certificate,
which is a multi-hour outage. The retries were never going to win, and the run
burned its single daily attempt at 02:46 UTC. Widening the ladder to five
minutes would still have lost.

**Shipped:** a second `schedule:` entry at 08:43 UTC, in front of a `gate` job
that decides whether the attempt is needed. On a night that already went green
the gate is a ~10 second no-op; on a night that failed it runs the full refresh
again, six hours later, by which time a transient upstream is usually back. No
invariant moved: a broken source still breaks the run, nothing stale deploys,
and a genuinely broken night still ends red — twice.

Two design notes worth keeping:

* The gate is **fail-safe toward running**. `refresh` skips only on an explicit
  `should_run == 'false'`; a missing output or a failed gate falls through to
  running, guarded by `!cancelled()`. The dangerous direction here is a silent
  skip — a nightly that quietly stops refreshing raises no alert at all, which
  would be strictly worse than the outage this fixes.
* The gate counts *successful runs started today* rather than looking for
  today's data commit, because a night with no upstream changes legitimately
  commits nothing ("No data changes to commit") and would otherwise re-run the
  whole pipeline for no reason.

Rejected alternatives: widening the retry ladder (does not reach a multi-hour
outage) and fail-soft with a staleness marker on the site (needs a contract
field plus render support, and concedes the never-deploy-stale line).

## Maintenance — claims guards facing the 2027-01-01 rollover — RESOLVED

Filed 2026-08-29 while fixing the rejection-share failure. `complete_years()` /
`GENERATION_YEAR` in `pipeline/tests/test_claims_audit.py` make many guards read
the latest *complete* year, so on 1 January the tested value steps to a new year
with no data drift at all. Measured against the 2026-08-27 data, these are the
2026 values that take over in 2027:

| guard | 2026 value taking over | threshold | verdict |
|---|---|---|---|
| `check_kev_three_week_rule` | median 14.0d | band 14-28 | exactly on the floor |
| `check_severity_headline` | 53.5% | band 33-55 | 1.5pp of ceiling left |
| `check_concentration_reversal` | top5 48.1% | needs >56.6% and >50% | fails as it stands |
| `check_entrants_top3_recruiting` | 2026 newcomers 41 | must beat 2023's 75 | cannot pass |
| `check_volume_belongs_to_a_handful` | top5 48.1% | floor 40 | 8.1pp, drifting down |
| `check_cna_nine_plus` | window slides off 2024 | floor 30 | max drops to ~30.9 |
| `check_kev_getting_slower` | 2026 17.0d vs 2023 12.0d | strict > | margin 14d -> 5d |

`check_flood_partial_year_mark` and `check_entrants_top3_recruiting` already
document the January failure as intentional ("false every January ... reword the
caption seasonally"). The other five do not — that exposure is unplanned.

Also drifting on data rather than the calendar: `check_epss_disconnect`
(~77 days of headroom) and `check_flood_critical_volume` (~92 days).

**Resolved 2026-09-08.** The September review found twelve such guards, not
seven: five more read the latest complete year through the same seam
(`check_rejection_share_story`, `check_wednesday_baseline_and_clamps`,
`check_old_id_share`, `check_newest_milestones_sit_past_the_testable_edge`,
and the offline e2e test's hardcoded CWE window 2016–2025, which also read the
machine clock). Every one now uses the backlog's third option — the claim is
pinned to a named year, or reworded so it holds on both sides of the rollover
— with the guard re-pointed to the same years and the anchors re-quoted:

| guard | copy now says | guard now judges |
|---|---|---|
| severity_headline | "About half of all CVEs ship as High or worse" | 40–60% |
| kev_three_week_rule | "from 2022 through 2025 … three weeks — and the 2026 listings are coming in at two" | 2022–25 in 14–28 d; 2026 in 7–21 d |
| rejection_share_story | "2024 and 2025 bent it back up" | those two rows vs 2023 |
| flood_critical_volume / partial_year_mark | "in 2024 and 2025 … 2026 passed that mark with months to spare" | 2024–25 in 3,000–4,400; 2026 ≥ 4,400 |
| concentration_reversal | "seventeen-fold between 2015 and 2025 … in 2025 … a majority … a third straight year" | 2025 > 50%; 2023 < 2024 < 2025; 2015→2025 growth 15–20× |
| entrants_top3_recruiting | "2023, 2024 and 2025" | top-3 over complete years == those |
| cna_nine_plus | "a third or more" | max ≥ 28% (window slides ~31% in January) |
| old_id_share | "In 2025, one in five … 2026 is running lower" | 2025 in 15–27; 2026 < 2025 |
| wednesday_baseline | "a decade earlier the peak sat later in the week" | baseline peak after Tuesday |
| patch_tuesday_multiple | "two to three times" | 1.8–3.8× |
| most_recent_below_1pct | "roughly half or more" | 40–90% |
| top25 "several" | "a few never crack" | 2–20 |
| e2e CWE window | — | relative to the run's own generated_at |

Deliberately left to fail on 2027-01-01: `check_newest_milestones_sit_past_the_testable_edge`
is pinned to "the 2026 milestones" because the AI Alibi's argument must be
re-examined against 2026's completed data when the clock absorbs it — that
failure is the reminder, and the test says so. `check_kev_getting_slower`,
`check_more_assignors_than_ever` and `check_volume_belongs_to_a_handful`
pass on the 2026 values as they stand.

**Changed 2026-12-25.** The re-examination was done early, by building
ai_alibi.json from the committed inputs with a 2027-01-01 date. 2026 becomes
complete but stays provisional, no verdict uses it, and the results match
(4 judged, 0 earlier). The hero now says the 2026 milestones fall after the
last settled year, and the guard trips when 2026 settles. The same build with
2025 settled (~2027-03-31) judges 8 tests, 0 earlier; "well under a fifth" of
the late-2000s cohort became "less than a fifth" because 2025 stands at 13.8%.
Declined: leaving the guard to trip on January 1, because a red night loses
history that cannot be rebuilt.

Rehearsal: `CYBERMON_REHEARSE_YEAR=2027 python -m pytest pipeline/tests`
judges every raw-series guard as if the edition were generated next year.
Headline blocks are computed by the pipeline and cannot be rehearsed from
committed data; those guards are the pinned ones above.

**Extended 2026-10-03.** That rehearsal models the partial year becoming
complete; it does not model the new year that has barely started, and
`test_claims_copy.py` ignored the variable altogether, so nine guards that
would have gone red in the first week of January 2027 passed it (CVE volume
"rises every year" would have stayed red for most of the year). All suites
now share `pipeline/tests/claims_support.py`, and the full January check is
three runs, all green except the guard above that fails on purpose:

    CYBERMON_REHEARSE_YEAR=2027 python -m pytest pipeline/tests
    CYBERMON_REHEARSE_YEAR=2027 CYBERMON_REHEARSE_TINY=low  python -m pytest pipeline/tests
    CYBERMON_REHEARSE_YEAR=2027 CYBERMON_REHEARSE_TINY=high python -m pytest pipeline/tests

`TINY` appends a few-days-old 2027 row to every year series (counts at 1%,
other numbers zeroed or doubled). A guard that reads the current year must
go through `claims_support.judged(year, n, min_n=...)`. Re-run all three in
mid-December: the plain run judges 2026 on its values as they stand, so a
"2026 grew over 2025" guard can fail there in October and pass by year end.
`python tools/claims_history.py --last 9` runs the guards against each past
nightly edition, which is how a rewritten claim is tested for headroom.

## Shipped outside the backlog

### AI Credits — SHIPPED as module 22
Live as **22 · AI Credits** ([credits.html](../site/credits.html)). Not a
backlog candidate — it started 2026-09-20 as a reader's question (what do
Anthropic, OpenAI and Google actually have to show in the CVE record?) and
earned a page because the answer needs computation no other module does: a
graded match of every credit line against a committed finder registry.
- **Thesis:** thousands announced, hundreds credited in CVE records — and the page is about that
  attribution record, not about what AI "really" found.
- **Editorial decisions (2026-09-20):** LLM labs and AI-security vendors
  are split and never summed; labs count only when the credit names the
  model, vendors whenever named; finders' own announced numbers ARE drawn
  (hatched, sourced, to scale only when the unit is CVEs) — a deliberate
  break from module 21's no-external-numbers rule, because the gap is the
  thesis.
- **Second pass (same day):** an exploratory join against EPSS, the
  exploit corpora, CWEs and affected products turned up three findings
  worth charts — labs find memory-safety and crypto bugs at several times
  the baseline rate, attacker interest (EPSS / exploit code / KEV) is flat
  across all three populations, and half the lab record is five partnered
  projects — so the page grew a profile table, a weakness chart, a targets
  list and a public-exploit funnel stage. Considered and declined:
  correlating monthly credits with module 02's hype lanes (a 15-month
  series; any correlation would be noise) and per-lab EPSS comparisons
  (OpenAI's column is 13 CVEs).
- **External review (same day), all verified before acting:** (1) the
  "no AI finder before 2025" headline was false — CVE-2024-9143 credits
  "Google OSS-Fuzz-Gen" and the registry did not know the name; (2) credit
  roles were ignored, so 31 records crediting Claude as *remediation
  developer* were counted as finds — Anthropic 177 -> 146; (3) the copy read
  attribution as discovery and KEV absence as non-exploitation. Fixed: the
  `fix` tier, the OSS-Fuzz-Gen pattern, a cohort-age row, every funnel share
  on one denominator, a published ledger, and a full copy rewrite under one
  rule — write "credited", never "found"; state what was measured, not why.
  Still open from that review: outcomes measured at a fixed follow-up (e.g.
  90 days after publication) and matched on product and CNA; Nuclei
  detection templates counted separately from exploit code.
- **Open, as of close of day 2026-09-20** (in rough priority order):
  1. *Fixed follow-up comparison.* The exploit-corpus and KEV rows compare
     cohorts of very different ages (54% of lab-credited CVEs are under 90
     days old vs 24% of the baseline). The page now says so, but the honest
     fix is to measure outcomes N days after publication (KEV `dateAdded`
     and the Exploit-DB / Metasploit dates exist; Nuclei has none) and to
     match on product and CNA. Until then the comparison stays labelled
     descriptive.
  2. *Split Nuclei from exploit code.* "In an exploit corpus" lumps Nuclei
     detection templates with Exploit-DB and Metasploit. `PocData` already
     keeps the three id sets apart; emit them separately.
  3. *Match announced CVE ids.* "Credited here to date" sits beside an
     announcement with a different cut-off. OpenAI (14 ids), depthfirst (9)
     and AISLE's discoveries page publish their CVE ids — commit those lists
     and report the real overlap with the ledger instead of two loose totals.
  4. *Vendor evidence rule — Roland's call.* Vendors count at the `org`
     tier; 43% of vendor credits name a person, not the tool. The reviewer
     would not promote those to AI-assisted. Options: keep (current, stated
     on the page), add a system-tier-only toggle to the vendor funnel, or
     count vendors like labs.
  5. *Re-probe the registry.* OSS-Fuzz-Gen was missed because nobody looked
     for it. Probe 2025-26 credits for other unlisted systems (Copilot,
     Cursor, Devin, Jules, Amazon Q, Grok, DeepSeek, Qwen, "AI-assisted",
     "LLM") and promote what is real. The pre-2025 probe found nothing else.
  6. *Small:* the registry label "Google (Big Sleep)" should mention
     OSS-Fuzz-Gen like the lanes label does; the printed board slide clips
     its right-hand columns (KEV, first credit, CNAs); the copy review
     covered credits.html only, not the rest of the site.
  7. *Deploy race (site-wide, not this module).* A nightly that started
     before a push deploys its older checkout after CI has deployed the
     newer one — it happened 2026-09-20 16:19 UTC and blanked this page's
     new sections until CI was re-run. Skip the nightly deploy when `main`
     has moved past the run's checkout.
- **Upkeep:** `pipeline/ai_credits_data.py` is hand-curated. New finders
  appear monthly — re-probe the corpus with a broad net now and then and
  promote what is real. `CLAIMS` entries marked `live` (running counters)
  go stale by design; re-read them when editing. The claims guards in
  `test_claims_credits.py` WILL trip as the record grows ("a few hundred"
  first); that is a copy edit, not a bug.

### The AI Alibi — SHIPPED as module 21
Live as **21 · The AI Alibi** ([ai.html](../site/ai.html)). Not a backlog
candidate — it started as a reader's argument that the exploitation-speed
collapse is mostly a pre-AI phenomenon, and survived the house rules
because it adds computation rather than framing: a committed, per-row
sourced AI milestone table, an inflection test (three levels per metric
per cutoff, with the direction signed in the pipeline), and a cross-module
join of module 02's attention lanes against module 19's clock that no
existing page performs. That last point is what kept it clear of the
one-page-one-thesis rule the "KEV vintage" candidate below died on: a
milestone overlay alone would have been module 19 with annotations.
- **Thesis:** the industry blames AI for a clock that stopped moving a
  decade ago — and CyberMon's own series say so, at every cutoff a critic
  might prefer.
- **Findings on the launch edition:** 0 of 6 judged metric-era cells
  accelerated; 3 decelerated; ~100% of the gap metric's total travel was
  banked before ChatGPT, and 92% of it before 2013.
- **Landmines defused:** KEV latency excluded (its series starts 2023,
  inside the era under test); 5-year window means instead of endpoint
  years (1999 is 109 CVEs at a -800-day median); cut years never straddle
  a cutoff; eras under two complete years are withheld rather than judged
  off one anomalous cohort. Vendor figures that cannot be reproduced from
  the pipeline (Mandiant TTE, DBIR edge-device share) are prose-only and
  a test asserts they never reach the payload.
- **Open follow-up:** the timeline's month-precision rows could be
  tightened to day precision against their primary documents; and "AI as
  attack surface" (CVEs in AI/ML products per year) was scoped out — it
  needs `CveFacts` extended with vendor/product strings plus a curated
  classifier, and keyword-matching product names is a real landmine, so
  it belongs in its own pass. See the Tier 1 candidate note below.

## Scheduled 2026-09-22 — the next build round

Chosen by the owner from the 2026-09-22 ideas pass. Four new modules, three
additions to existing pages, and one instrument. Numbering continues from 22;
every item keeps the house rules — open data only, every number reproducible,
copy guarded by the claims audit, and time shown as the kind of time it is
(event, publication, or first observation by CyberMon).

### 23 · Record Tags — CVEs for software nobody supports — SHIPPED as module 23
Live as **23 · Record Tags** ([tags.html](../site/tags.html)), data
`cve_tags.json`, stage `pipeline/tags_metrics.py` (tallies ride the shared
corpus pass). Three charts: schema tags per year (count / share toggle,
x_ and ADP tags listed as context only); who tags (board per tag over the
last five years — 49 of 471 active CNAs set unsupported-when-assigned,
mitre sets 82% of disputed); severity of tagged records against the same
CNAs' other records (17.4% Critical vs 11.1%) and all records (9.4%).
Probe counts reproduced exactly from the checkout. Open: a "time
disputed" view needs CyberMon's own tag snapshots (the record has no tag
date). Original entry:
- **Thesis (revised after the count probe):** more and more CVE ids are
  issued for software its vendor had already stopped supporting. The record
  format lets a CNA tag a CVE `unsupported-when-assigned`; those tags went
  from 21 records (2020) to 423 (2025) and 373 by 2026-09-22. The `disputed`
  tag — the first-draft thesis, "argument is the fastest-growing category" —
  is flat: 85–137 records a year, ~0.3% of the corpus. The page says so
  rather than hiding it.
- **Probe (corpus cve_2026-09-22_0200Z, published records, CNA container):**
  `x_open-source` 2,442 · `x_freeware` 1,870 · `disputed` 1,499 ·
  `unsupported-when-assigned` 1,237 · `exclusively-hosted-service` 397 ·
  `x_known-exploited-vulnerability` 154; ADP containers carry only
  `x_bundling-flagged-by-CVE-Program` (39). The three unprefixed tags are
  the schema's; `x_` tags are CNA-private and reported only as context.
- **Signals:** per-year count and share for each schema tag; the CNAs that
  apply `unsupported-when-assigned` and `disputed` (who tags, and how
  concentrated tagging is); tagged records' severity against the year's
  baseline.
- **Source:** `containers.cna.tags` in the cvelistV5 corpus already read
  nightly.
- **Caveats for the copy:** a tag records that a dispute or end-of-life
  status was *noted by the CNA*, not that it is correct; untagged is not
  "supported" or "undisputed" — most CNAs never use the tags. The record
  carries no tag date, so no "time disputed" chart until CyberMon's own
  snapshots accrue.

### 24 · Incident Clock — SEC cyber-incident filings — SHIPPED as module 24
- **Shipped 2026-09-22 (first edition pending):** `incidents.html`, group
  "industry". Fetcher `pipeline/fetch_sec_incidents.py` (module 02's EDGAR
  URL + User-Agent, 0.25s pacing, bounded retry; month windows halved at the
  10,000-hit cap; paged by `from`; dedup by accession number), stage
  `pipeline/sec_incidents_metrics.py`, contract
  `pipeline/sec_incidents_contracts.py`. Queries: `q="Item 1.05"`
  forms `8-K` (the root form, which returns the 8-K/A amendments too; the
  first editions ran `8-K,8-K/A`, which EDGAR answers with amendments only,
  and counted zero originals — fixed 2026-09-23), counted by EDGAR's item list; `q="cybersecurity
  incident"` forms `8-K`, counted when items hold 8.01 and not 1.05 and the
  phrase hit the primary document. Three sections: monthly/quarterly
  filings, amendment lag (CIK + nearest prior original, first amendment),
  receipts board with EDGAR links. The build sandbox could not reach
  efts.sec.gov, so the committed edition is `status: "empty"` (nodata cards,
  meta `{"status": "empty"}`) and the response shape is assumed from the
  documented EFTS format.
- **Open:** (1) the first nightly must confirm the assumed response shape
  — read `diagnostics` in `sec_incidents.json`: `phrase_fallback_*` should
  be 0 (items present), `dropped_*` ~0, `hits_* > filings_*` (one hit per
  document), `filings_105`/`filings_801` plausible, `requests` in the low
  hundreds; spot-check a handful of receipt links. (2) The 8.01 phrase is a
  first definition; tune it only with a before/after count in the commit.
  (3) Once real, add tolerant claims guards for any prose that states a
  trend (the thesis's "trickle" and "drift toward 8.01" are deliberately
  not asserted in the copy yet). (4) The footer disclaimer now names the
  receipts board as the one place an affected organisation is named —
  owner to confirm that editorial line.
- **Thesis:** since December 2023 a US public company must disclose a
  material cybersecurity incident on Form 8-K Item 1.05 within four business
  days of deciding it is material. The filing record shows how the rule is
  actually used: a trickle of Item 1.05 filings, amendments that arrive
  months later, and a drift toward voluntary Item 8.01 disclosures after the
  SEC's May 2024 guidance.
- **Signals:** Item 1.05 8-Ks per month/quarter; 8-K/A amendments and the lag
  from the original filing to its amendment; Item 8.01 cyber-incident
  filings beside them; distinct companies filing.
- **Source:** EDGAR full-text search (`efts.sec.gov/LATEST/search-index`),
  already used by module 02's EDGAR lane (same client, User-Agent and pacing
  rules). No key.
- **Caveats:** full-text matching finds filings that *mention* the item; the
  item list EDGAR indexes per filing is the filter. The incident date is
  prose, not a field, so the page measures filing cadence and amendment lag,
  never "time from breach to disclosure".
- **Feasibility:** medium — pagination and de-duplication by accession
  number; carry-forward on an EDGAR outage like HIBP/Ransomwhere.

### 25 · Advisory Gap — GitHub advisories vs CVE — SHIPPED as module 25
- **Shipped 2026-09-22** (`advisories.html`): reviewed GHSA advisories per
  GitHub publication year × ecosystem with/without a CVE alias (ecosystem
  picker + share view; last-90-days no-CVE drawn provisional), the no-CVE
  share per ecosystem, severity with vs without. Real numbers at launch:
  34,677 live reviewed advisories, 2,904 (8.4%) without a CVE; crates.io
  26.7%, GitHub Actions 25.5%, npm 15.1%, Maven 1.4%; Critical is 22.1% of
  the no-CVE set vs 12.4% of the CVE set. The thesis's "large share" is
  the ecosystem story, not the overall one — the copy says so.
- **Verified:** all GHSA records in the exports carry
  `github_reviewed: true` (two withdrawn legacy records predate the flag);
  a 45-record sample matched GitHub's own advisory-database files, but OSV's
  alias list also links CVEs from the CVE side (6 of 400 sampled
  CVE-aliased advisories have no CVE in GitHub's file), so the no-CVE count
  is the narrower one — the methodology says so.
- **Open:** OSV's alias list vs GitHub's own `cve_id` could be split exactly
  from the advisory-database repo if it is ever fetched.
- **Thesis:** the software ecosystems grade their own vulnerabilities now.
  A large share of GitHub-reviewed advisories never gets a CVE id, so a
  program that watches only CVE misses them (the "registries are faster"
  framing was tested earlier and killed — this is about coverage, not speed).
- **Signals:** reviewed GHSA advisories per year and ecosystem, split by
  whether a CVE alias exists; the no-CVE share by ecosystem; severity of
  advisories with and without a CVE.
- **Source:** OSV per-ecosystem exports
  (`osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`), which
  carry GitHub-reviewed advisories with their aliases. Reachable, no key.
- **Caveats:** OSV mirrors reviewed advisories only; a CVE alias can be added
  later, so a young advisory's "no CVE" can change (young cohorts flagged).
- **Feasibility:** medium — shares one fetcher with module 26.

### 26 · Registry Malware — malicious packages — SHIPPED as module 26
- **Shipped 2026-09-22** (`malware.html`): MAL reports per registry per
  month (stacked / log-scale lines), each year's share by registry,
  withdrawn reports. Real numbers at launch: 238,022 reports since Nov
  2021; Nov 2025 alone 142,256 (59.8%), 142,153 of them crediting
  amazon-inspector; 356 withdrawn; npm 93%; PyPI carried 2023.
- **Nightly:** one shared fetcher (`fetch_osv.py`) for 13 exports,
  conditional GETs against `.cache/osv_state.json.gz` (actions/cache).
  npm's 215 MB zip changes most days, so the saving is on the smaller
  exports; OSV's `modified_id.csv` would allow a per-record incremental
  sync if the download ever matters.
- **Thesis:** package registries are the new watering hole, and the takedown
  log is public.
- **Signals:** `MAL-*` reports per ecosystem per month (npm, PyPI, crates.io,
  RubyGems, NuGet, Go…); withdrawn reports; share of the year's reports by
  ecosystem.
- **Source:** the same OSV exports (OpenSSF malicious-packages feed).
- **Caveats:** counts reports, not installs or victims; a report's date is
  when it was published to the feed, not when the package went live.
- **Feasibility:** easy once module 25's fetcher exists.

### CVSS 4.0 adoption — a section on module 01 — SHIPPED as section 10 of module 01
Live on [cve.html](../site/cve.html) (section 10), data `cvss_v4.json`,
stage `pipeline/cvss_v4_metrics.py`. Monthly/yearly coverage classes from
the CNA container (ADP scores not counted; `neither_adp` shows the gap),
the adopters board, and the v4.0 − v3.x histogram with band agreement
(69% same band, median −0.1). Headline filled from data. Probe counts
reproduced (21,509 of 68,708 in 2026 on the checkout). Original entry:
- **Thesis:** CVSS 4.0 shipped in November 2023; the record shows who
  actually moved to it.
- **Signals:** share of each month's newly published records carrying a
  v4.0 score (v4 only / v3 and v4 / v3 only / neither) — probe: 30 records
  in 2022, 3,577 in 2024, 12,419 in 2025, 21,509 of 68,708 (31%) in 2026 so
  far; the CNAs that
  switched; on records scored in both, how v4 compares with v3.
- **Source:** the corpus pass (metrics already separates the versions).

### Ransomware-flag lag — a section on module 12 — SHIPPED as section 03 of module 12
Live on [changelog.html](../site/changelog.html) (section 03; receipts moved
to 04), additive `flag_lag` block in `kev_changelog.json` from
`pipeline/kev_changelog.py`. At launch: 110 Unknown→Known flips after the
2023-12 step month (32 nightly-dated, 78 capture-dated upper bounds),
median 437.5 days after listing (IQR 124–1,107); by listing year 2021
1,721 d → 2025 142 d (recent years capped by entry age); none went back.
Original entry:
- **Thesis:** CISA's "known ransomware use" flag is often set long after an
  entry is listed; the changelog already logs every flip.
- **Signals:** days from `dateAdded` to the Unknown→Known flip, as a
  distribution and per listing year; flips that went back.
- **Caveats:** the 2023-12 column-introduction step is excluded (as in the
  flag-flip section); capture-granularity dates are upper bounds.

### Linux-kernel toggle — modules 01 and 04 — SHIPPED
Additive `without_linux` blocks in `volume_curve.json`,
`nine_eight_flood.json` (each with its own pace projection) and
`cna_concentration.json` (shares/HHI recomputed); a toggle beside the
existing controls on those three charts, with the "medians are not
subtractable" note. Findings on the page, claims-guarded: nearly every
unscored record since 2024 is the kernel's; the post-2023 top-5
re-concentration survives without it. Original entry:
- **Thesis check, not a thesis:** the kernel became a CNA in 2024 and
  published 4,287 records that year, 5,675 in 2025 and 6,547 in 2026 so far
  (~9.5% of the year). A toggle that removes it
  shows which trends survive without it.
- **Where:** the additive charts only — volume curve, the 9.8 flood, CNA
  concentration (top-5/top-10 share, HHI). Medians are not subtractable and
  stay as they are; the toggle says so.

### Mutation Observatory — instrument — SHIPPED
Live as [observatory.html](../site/observatory.html), linked beside The
Field in the nav and on the landing page. `pipeline/observatory.py` builds
`observatory.json` every run from the merged histories (no fetch, no
state): 9,827 events on 7,157 CVEs at launch. Open: the EPSS side is each
night's single biggest move only — the EPSS log keeps no other per-CVE
rows. Original entry:
- **What:** a per-CVE event trail built from the histories CyberMon keeps:
  rescores (`rescore_log.csv`), KEV additions / edits / removals
  (`kev_changelog.csv`), and the nightly biggest EPSS move
  (`epss_volatility.csv`). A daily event stream you can brush, a CVE search
  that shows one record's trail, and the events in the brushed window as a
  table with CSV export.
- **Rule:** every event is dated by first observation, labelled as such;
  nothing is drawn before monitoring began, and the page says which
  histories start when.

## Probed 2026-11-09 — security reports to open-source projects

### Report Load — what open-source security inboxes receive
- **Origin:** the owner's idea (2026-11-09): measure the effort and false
  positives that AI-generated security reports cause open-source projects.
  The probe narrowed it. Whether a report was AI-written cannot be seen from
  outside, and no project publishes hours. What can be counted: how reports
  were closed at the one large project that discloses all of them (curl),
  which of those curl itself labeled AI slop, how many valid reports other
  programs resolved, and what maintainers wrote in their security policies.
- **Thesis (provisional):** at curl the rejected reports came first and the
  valid ones followed. The resolved share of curl's reports fell to 3.8% in
  2025 Q4; in 2026 Q2–Q3, after the bounty ended, volume stayed high and the
  resolved share was 22.4% and 30.7%. curl-assigned CVEs: 9 in all of 2025,
  46 in 2026 Q1–Q3 (cvelistV5, 2026-10-03). HackerOne's stated reason for
  pausing the Internet Bug Bounty (effective 2026-03-27, its policy page) is
  discovery outpacing remediation, a problem with valid reports, not junk.
- **Signals (probe numbers):**
  1. *curl's outcome mix per quarter*, 2025 Q1 onward. Reports / resolved:
     2025 Q1 15/2, Q2 31/3, Q3 52/3, Q4 79/3; 2026 Q1 62/4, Q2 116/26,
     Q3 101/31, Q4 to Nov 9 65/15. All 687 curl entries: not-applicable 282,
     informative 222, resolved 163, duplicate 12, spam 8.
  2. *Reports curl labeled AI slop*: Stenberg's gist (49 HackerOne links,
     updated 2026-10-28). All 49 match the hacktivity pull: not-applicable 42,
     spam 6, informative 1. 37 of curl's 166 rejected 2025 reports (22%).
     The list ends in 2026 Q1 with the bounty, and its header says other
     suspicious reports are left out: a lower bound, never "the AI share".
  3. *Valid reports per program per year* (resolved or bounty-awarded
     entries, listed even when undisclosed), 2025 → 2026 to date: Nextcloud
     178 → 370, curl 11 → 76, Node.js 16 → 63, Rails 10 → 25, phpBB 1 → 23,
     Django 7 → 15, RubyGems 3 → 10, Ruby 7 → 6, Kubernetes 20 → 15, IBB
     33 → 0. Compare each program only with itself.
  4. *Policy clauses*: module 30's universe, SECURITY.md at the repo root,
     `.github/` or `docs/`, or inherited from the owner's `.github` repo.
     972 packages on GitHub (867 repos); 477 have a policy; 17 mention AI
     (npm 0, PyPI 8, crates 5, RubyGems 4). Dated by the first commit whose
     text matches: 14 of 15 policy files dated, the earliest 2025-06-30
     (diff-lcs), the other 13 in 2026. Stances differ: most reject fully
     AI-generated reports; fastapi/typer, rustls and pydantic ask for
     disclosure or a human check; puma added "AI reports are welcome"
     on 2026-10-30. A stance column needs a written coding rule first.
  5. *Program state* (HackerOne `submission_state`, read 2026-11-09): IBB,
     Django, phpBB and ownCloud paused; nodejs-ecosystem disabled; curl open
     without a bounty. A snapshot only; keep it as a collector (the CNA
     roster pattern). Dated history may come from
     `hackerone.com/<handle>/policy_versions` (not probed).
- **Sources:** HackerOne's public GraphQL endpoint
  (`https://hackerone.com/graphql`, no login):
  `search(index: CompleteHacktivityReportIndex, query_string:
  "team_handle:<h>")` with `submitted_at disclosed disclosed_at
  latest_disclosable_action report { substate } team { handle }`, and
  `team(handle:) { submission_state offers_bounties }`. `robots.txt` on
  hackerone.com allows everything; the general and community terms have no
  clause against automated reads of public pages (community terms A.3.3
  forbid bypassing access controls, which this does not). It is not the
  documented API (`api.hackerone.com` needs a token), so the schema can
  change without notice. GitHub GraphQL with the pipeline token for policy
  files. cvelistV5 (already ingested) for curl-assigned CVEs. The gist has
  no license: publish counts and a link, never its text.
- **Landmines found:**
  - `query_string: "team:curl"` matches the team *name*; the handle filter
    is `team_handle:`. `team_handle:nodejs` also returns nodejs-ecosystem
    entries, so filter on `team.handle` after the fetch.
  - Hacktivity shows an undisclosed report only once it is resolved or
    paid (`BugResolved` / `BountyAwarded`). Rejected reports appear only if
    the program discloses them, so the rejected share is measurable at curl
    alone. Everywhere else hacktivity is a count of valid reports, never a
    denominator.
  - curl's complete disclosure starts in 2025: the median submit-to-disclose
    lag for rejected reports is 22 days for 2024 submissions, 1 day for 2025
    and 2 days for 2026, and its 2019–2020 rejections were disclosed in a
    2021 batch. Earlier quarters are a partial sample; the series starts
    2025 Q1.
  - `cve_ids` on a hacktivity entry lists CVEs the report *mentions*
    (2013-era ones, and 84 rejected reports carry some), not CVEs it
    produced. Join to cvelistV5 by assigner instead.
  - `substate` is the report's current state and can change; snapshot it
    each run.
- **What it cannot say:** how many reports were AI-written; maintainer
  hours; anything about projects outside HackerOne or outside module 30's
  list. Effort figures (Stenberg's estimates) stay in prose, with a test that
  keeps them out of the payload, as in module 21.
- **Not checked:** per-report fields such as `report_tags` and
  `intake_agent_closed` (the session's permission check stopped per-report
  reads, and the module would publish counts only); `policy_versions`;
  Google's open-source VRP status; why Nextcloud's valid reports doubled
  (nothing labels them).
- **Feasibility:** medium. Two fetchers (HackerOne GraphQL, GitHub policy
  files), one committed history CSV (policy clauses plus program states),
  module 30's universe and cvelistV5 reused. Main risk: the undocumented
  GraphQL schema; pin the query in a fixture test and fail loudly when a
  field disappears. Keep it apart from module 22: that page is about who is
  credited; this one is about what arrives in the inbox.
- **Declined:** a headline "AI false-positive rate"; hours as data; storing
  or publishing report text.

## Fresh candidates — probed 2026-07-18

Six ideas probed live this round (every endpoint fetched, not taken from
docs). Four land as new modules — two with a thesis the data forced us to
sharpen; one folds into an existing module instead of duplicating it.

### The Vulnrichment handoff (ADP enrichment coverage) — SHIPPED as module 16
Live as **16 · Vulnrichment** ([adp.html](../site/adp.html)). Ships the
monthly CISA-ADP enrichment curve (bucketed by the container's own
`dateUpdated`, not the CVE publish date — CISA back-fills legacy records),
the SSVC/CVSS/CWE add-shares, and the sole-enricher board. The
NVD-2024-collapse overlay was dropped: the site's own NVD history starts at
launch, so there's no 2024 flow to chart honestly — NVD's slowdown is prose,
the live backlog is client-side scale context. See `pipeline/adp_metrics.py`
and data-contracts.md. Original candidate note:
- **Thesis:** when NVD's analysis pipeline stalled in 2024, CISA's
  Vulnrichment program quietly became the de-facto enricher of the CVE
  record — here is the handoff, month by month, against the curve of NVD's
  own retreat (module 01).
- **Signals:** share of each month's CVEs carrying a `CISA-ADP` container
  (the handoff curve) overlaid on NVD's analysis-rate collapse; what ADP
  adds most (SSVC near-universal, CVSS/CWE selective patch-ins); the "is
  anyone else an ADP?" answer — effectively no, CISA is the sole
  substantive enricher.
- **Source:** `containers.adp[]` in the cvelistV5 corpus already ingested
  nightly — no new fetch. Spot-probed via `cveawg.mitre.org/api/cve/<ID>`
  (HTTP 200): `CISA-ADP` is a stable provider (orgId 134c704f…) carrying an
  SSVC decision point plus KEV/CVSS/CWE where present. Licensing already
  cleared (CVE Program terms; corpus republished by modules 01/04/11/13).
- **Feasibility:** easy — reuses ingested data; the new work is one coverage
  metrics builder, not a fetch. Landmine: bucket by the CISA-ADP container's
  own `dateUpdated`, not the CVE's `datePublished` — CISA back-fills legacy
  KEV records (a 2019 CVE's ADP block is stamped 2025), so a publish-date
  axis would smear a false pre-2024 signal.

### EPSS volatility — SHIPPED as module 17
Live as **17 · EPSS Volatility** ([epssvol.html](../site/epssvol.html)).
Committed-history diff collector: each night the pipeline diffs the EPSS feed
(probability and percentile) against the night before and appends one row per
snapshot to `site/data/history/epss_volatility.csv` — a new irreplaceable
dataset (FIRST publishes only the current snapshot). Three charts: the
percentile-vs-probability gap, weekly material threshold crossings, and the
biggest single-day movers; model-version resets quarantined. Like Silent
Rescores the record starts at first deploy — the CSV ships empty and the page
renders "not enough data yet" until diffs accumulate. Distinct from module 10
(stability, not accuracy). See `pipeline/epss_volatility.py`. Original
candidate note:
- **Thesis:** teams triage by EPSS *percentile* — a number that moves under
  ~98% of CVEs every night while the model's actual probability holds for
  ~99% of them. The churn is real, largely a population artifact, and nobody
  keeps the log. *(Probe relocated the thesis: the raw score barely twitches;
  the spin is in the percentile teams actually gate on.)*
- **Signals:** daily share of CVEs whose raw score crosses movement
  thresholds (the "material churn" line, a few hundred/day); top single-day
  swings; the headline gap between percentile movement (~98%/day) and
  probability movement (~1%/day); model-version reset shocks quarantined
  from the trend (a header `model_version` change is a whole-distribution
  jump), the same treatment as the KEV launch-batch quarantine.
- **Source:** `epss.cyentia.com/epss_scores-YYYY-MM-DD.csv.gz` (301 →
  `empiricalsecurity.com`, 200); gzip, header carries `model_version` and
  `score_date`, columns `cve,epss,percentile`; ~349k CVEs/day. Dated files
  backfill for years, so the whole history seeds on day one. CyberMon
  already fetches the current CSV nightly (`fetch_epss.py`). License: FIRST
  grants EPSS free with attribution.
- **Feasibility:** easy — diff-yesterday-against-today-then-append is the
  `rescore_tracker` / `kev_changelog` pattern. Distinct from module 10
  (accuracy, not stability). Two honest caveats: title it "volatility," not
  "churn" (module 07 owns that word); and the moat is softer than the KEV
  changelog — the daily snapshots are publicly archived, so CyberMon becomes
  the only *maintained* per-CVE churn log, not the only possible source.

### Threat-actor naming chaos — SHIPPED as module 14
Live as **14 · Naming Chaos** ([naming.html](../site/naming.html)). Shipped
the current-release snapshot: a most-renamed leaderboard plus the
alias-count distribution over the active intrusion-sets, reusing the ATT&CK
fetch primitives (no new upstream). Real v19.1 numbers: 174 active groups,
105 carrying an alias, APT28 and Mustang Panda tied at 15 alternates. The
alias-**inflation time series** (aliases per release) is the documented
follow-up — it needs a one-time per-version alias backfill, the module-07
pattern — and MISP stays the optional broadening. See
`pipeline/naming_metrics.py` and data-contracts.md. Original candidate note:
- **Thesis:** one adversary, sixteen names — every vendor rebrands the same
  actor in its own house taxonomy, so the "naming standard" is a marketing
  surface. APT28 answers to Fancy Bear, Forest Blizzard, Sofacy, STRONTIUM,
  IRON TWILIGHT.
- **Signals:** most-renamed leaderboard (alias count per actor); alias
  inflation over time — a genuine series off the versioned bundles module 07
  already caches (348 → 592 alias strings v10.0 → v19.1, outpacing actor
  growth); how many distinct vendor taxonomies collapse onto one MITRE
  group.
- **Source:** MITRE ATT&CK enterprise STIX bundle (attack-stix-data,
  `enterprise-attack.json`, HTTP 200, v19.1): 189 intrusion-sets, 187 with
  an `aliases` array. Already fetched and version-cached by module 07 — a
  parse pass over data on disk. Optional broadening: MISP threat-actor
  galaxy (1,017 clusters, dual CC0/BSD-2). ATT&CK ToU already cleared.
- **Feasibility:** easy — no new fetch for the core; MISP is a cheap
  optional stretch, though ATT&CK↔MISP name-matching is fuzzy (keep it a
  labeled side signal). Caveat: ATT&CK's alias list is MITRE's own curation
  and ~40% of actors carry no alias, so the leaderboard reflects the famous
  ~30 — state it in the footnote.

### GHSA vs CVE — ecosystem coverage gap
- **Thesis:** the software ecosystem grades its own vulnerabilities now, and
  roughly one in six GitHub-reviewed advisories never becomes a CVE the
  government records. *(The "registries grade faster than the CVE program"
  framing was probe-tested and killed — GHSA and NVD publish in near-
  lockstep, median lag ≈ 0 days. The durable story is coverage, not speed.)*
- **Signals:** lead chart — share of GHSA reviewed advisories with no CVE
  alias, per month (~17% in the sample), the slice the CVE program never
  sees; reviewed advisories per ecosystem per month (npm/PyPI/Maven/Go/…),
  the ecosystem-native tagging CVE never had; ecosystem mix over time.
- **Source:** `github/advisory-database` git repo, OSV JSON under
  `advisories/github-reviewed/YYYY/MM/GHSA-…`. Tree API (not truncated):
  33,347 reviewed advisories, 2017–2026; each file carries `aliases`→CVE,
  ecosystem, and both `github_reviewed_at` and `nvd_published_at` (both lag
  legs in one file). License: CC-BY 4.0. Distinct from the OSV
  registry-malware item below — that counts MAL-* takedowns; this is GHSA-*
  reviewed vulnerability advisories.
- **Feasibility:** medium — bulk git (~3.5 GB), clone-once + incremental
  pull (the ATT&CK pattern; the unauthenticated API is 60/hr, too tight to
  ingest with). Landmine: the directory year is the ingestion date, not
  disclosure — bulk backfills spike 2022 and 2026 — so every series must key
  off the JSON date fields.

### Detection-rule churn (Sigma) — SHIPPED as module 28 (Detection Rules)
- **Shipped 2026-11-05** (`sigma.html`, data `sigma_coverage.json`, stage
  `pipeline/sigma_metrics.py`, fetcher `pipeline/fetch_sigma.py`, technique
  timeline `pipeline/attack_techniques.py`). First edition at SigmaHQ commit
  77145ed8 (2026-11-05): 3,980 rules (3,807 active, 173 deprecated; the 87
  in `unsupported/` left out), 3,499 with a technique tag. Rules dated per
  year peak at 1,023 in 2022, then 725, 284, 222 (2025). Coverage of
  today's 227 ATT&CK v20.0 techniques: 75.3% (171), down from 82.8% in
  2023Q1 (159 of 192): the list grew by 35, the covered count by 12. Median wait
  from ATT&CK entry to a first rule: 275 days over the 124 techniques that
  entered from v2.0 to 2024-11-05; 50 of them carry a tag on a rule older
  than the technique. Of 21 techniques that entered in 2023–2025, none had a
  rule within a year; of 115 from 2018–2022, 66 did.
- **What the probe found.** GitHub's REST API and the codeload tarball are
  403 from the build network; `git ls-remote` + `git clone --depth 1 --bare`
  over https work (~10 MB, ~2 s), so the nightly speaks git: one ls-remote,
  a clone only when the head moved. Module 07 keeps release dates and
  counts but, by design, no technique ids, so the stage derives a technique
  timeline (debut / retirement per ATT&CK id) by reading every enterprise
  bundle once (42 bundles, ~1.5 GB, ~65 s, one time) and publishes it in
  `sigma_coverage.json` so a lost cache rebuilds without re-reading them.
  The rules' `modified` date is a rough deprecation date: against the git
  commit that moved each file into `deprecated/` (a blob-less history
  clone, not used by the nightly), the median gap was 46 days and 73% fell
  within a quarter. Tags are read as they stand today: SigmaHQ relabels old
  rules when ATT&CK reorganises (v19 split T1562 into T1685–T1690; 206
  rules now tag T1685, the oldest dated 2017), so a technique's first rule
  can predate its debut — counted as zero wait and shown separately. A
  strict stdlib reader replaces PyYAML; it matched PyYAML on all 3,980
  files.
- **Open:** the rule `date` is an author date; a blob-less history clone
  could date additions by commit instead (rename tracking needs blobs, so
  it is not free). Techniques of v1.0 (77 today) are left out of the lag:
  they existed before the first indexed release.
- **Thesis:** detections chase last year's technique — Sigma coverage lags
  the ATT&CK catalog it claims to defend.
- **Signals:** Sigma rules added vs. deprecated per quarter (`date`,
  `status`, the dedicated `deprecated/` tree); ATT&CK technique coverage
  over time — share of module 07's technique list with at least one rule
  (sub-technique tags rolled up to the parent); median lag from a
  technique's ATT&CK debut (module 07 has release dates) to its first Sigma
  rule.
- **Source:** `github.com/SigmaHQ/sigma` (git, no auth): ~3,142 active rules
  under `rules/` (~4,238 repo-wide), tree not truncated; rules carry
  `date`/`modified`/`status`/`tags` including `attack.tXXXX`. License:
  Detection Rule License 1.1 — MIT-style permissive, publish/distribute
  granted (checked against the DRL text); credit SigmaHQ + DRL in the
  footnote.
- **Feasibility:** medium — clean nightly git fetch; work is a YAML parse of
  ~4k files plus the join to module 07's technique list. Caveats: not every
  rule carries a technique-level tag (compute coverage only over those that
  do); a rule's `date` is not its git-commit date, so treat "added" as
  approximate.

### KEV vintage — fold into module 03, not a new module — SHIPPED as kev.html section 05
Shipped 2026-11-05 as **05 · CVE age at listing** on kev.html (section key
`kev_vintage`, no new file: `kev_latency.json` gained `vintage_by_year` and
`oldest_recent`, and its `3y+` bucket is now `3-5y` / `5-10y` / `10y+`).
On the launch data the over-a-year share was 24.6% (2023), 24.2% (2024),
22.9% (2025) and 18.0% for 2026 so far; the decade-old part rose from 1.1%
to 5.3% (2 to 15 listings), too few to call a trend. In the 12 months to
2026-11-05, 15 of 313 additions were CVEs published more than ten years
earlier, the oldest CVE-2008-4128. Guards: `test_claims_kev_vintage.py`.
Original entry:
Probed and deliberately **not** promoted. "How old is a CVE when CISA adds
it to KEV" is the same `dateAdded − datePublished` subtraction module 03
already computes, buckets, and quarantines; a separate page replotting it
under a "vintage" caption is a one-page-one-thesis violation. The live data
also kills the "old inventory" thesis at the median — post-quarantine the
2025 median KEV add is ~27 days old, and only a durable ~15% tail is 1y+ old
(2007-era CVEs still land). Ship the survivor as a **counterpoint chart in
module 03**: split the lumped `3y+` latency bucket into `3–5y / 5–10y /
10y+`, add a per-year "vintage share" line (generalising the `pct_over_365d`
field module 03 already emits), and an "oldest CVEs still landing" callout.
No new fetch, no new contract file.

## Snapshot collectors — become the historical record (probed 2026-07-11)

The NVD backlog history proved the pattern: when an upstream publishes
only current state, a nightly snapshot makes CyberMon the only
historical record in existence. Candidates below were endpoint-probed;
each accumulated dataset is irreplaceable by construction (covered by
the weekly data-backup tags). Shipping now as modules: the KEV
changelog, the silent rescoring tracker, and NVD throughput.

### CNA roster history — SHIPPED as module 18
Live as **18 · CNA Roster** ([roster.html](../site/roster.html)). Shipped the
snapshot-collector: a nightly diff of the CVE Program's published org roster
into a committed churn log (onboarded / departed / scope_changed) plus a size
series, alongside the current composition by type, top-level root, reporting
root and country — the one section that is real from day one. The churn record
starts at first deploy because no accreditation date is published (onboarding =
first observed in our snapshots), so the size and flux charts are launch-thin
by design and say so, exactly like Silent Rescores. Real source: the roster
that powers cve.org's List of Partners
(`raw.githubusercontent.com/CVEProject/cve-website/dev/src/assets/data/CNAsList.json`,
~530 orgs). See `pipeline/fetch_cna_roster.py`, `pipeline/cna_roster.py` and
data-contracts.md. Original candidate note:
- **Thesis:** the CVE federation's true growth and churn — accreditation
  dates aren't published as history.
- **Signals:** onboardings/departures per quarter, scope changes,
  country and type mix over time.
- **Source:** cve.org org API (`/api/?action=getOrgs` responded 200);
  daily snapshot + diff.
- **Feasibility:** easy — one small JSON, compact committed state.

### Botnet weather (Feodo tracker) — SHIPPED as module 20

Shipped 2026-07 as the Botnet Weather module (`c2.html`): nightly snapshot
of the Feodo Tracker C2 blocklist into an append-only per-family count log
(`site/data/history/botnet_c2.csv`, listed + online per day), with today's
composition and infrastructure-age sections real from day one. Zero counts
are recorded, never refused — the tracker's FAQ credits its empty
stretches to the Emotet 2021 / Operation Endgame 2024 takedowns, and the
cliffs are the story. Aggregates only; no address is republished. See
`pipeline/fetch_feodo.py`, `pipeline/botnet_metrics.py` and
data-contracts.md. Original candidate note:
- **Thesis:** the C2 weather report — takedowns visible as cliffs.
- **Signals:** active C2 count by malware family, daily; family
  birth/death.
- **Source:** `feodotracker.abuse.ch/downloads/ipblocklist.json`
  (tested: live JSON, CC0, per-C2 family + first_seen). Count is small
  (single digits on quiet days) — which is itself the story.
- **Feasibility:** easy — tiny feed, append-only daily counts.

### TLD DNSSEC signing (registry-side hygiene lane)
- **Thesis:** pairs APNIC's resolver-side measurement with the
  registry side: which TLDs sign at all.
- **Source:** ICANN research pages respond but are HTML — needs a
  parse-feasibility pass before committing.
- **Feasibility:** medium — parsing risk; complements module 08.

### Bounty attack surface (Chaos dataset)
- **Thesis:** how much of the internet is formally in-scope for
  bounties, over time.
- **Source:** ProjectDiscovery Chaos public dataset; snapshot
  program/domain counts.
- **Feasibility:** easy-medium — weakest thesis of the four.

## Probed 2026-07-10 — verified sources, not yet scheduled

### Registry malware ledger (OSV)
- **Thesis:** package registries are the new watering hole, and the
  takedown log is public.
- **Signals:** malicious-package advisories (MAL-*) per ecosystem per
  month (npm, PyPI, crates); takedown volume trends.
- **Source:** OSV bulk zips per ecosystem (tested: npm all.zip serves,
  ~210 MB — ATT&CK-style cache-once pattern).
- **Feasibility:** medium — bulk size needs the state-cache pattern.

### CWE Top 25 vs reality — SHIPPED as module 15
Live as **15 · CWE Top 25** ([top25.html](../site/top25.html)). Shipped as
its own module: the latest official MITRE CWE Top 25 (hand-committed in
`pipeline/cwe_top25_data.py`, the only new source) set against raw
first-listed-CWE prevalence over a five-complete-year window and the
KEV-exploited cut, both read from the shared streaming aggregate (one
additive accumulator, `agg.kev_cwe_counts`). Two charts — official rank
vs. measured prevalence rank (the divergence board), and the KEV share of
each official class. Honesty note carried in the methodology: MITRE's own
Top-25 formula derives from NVD CVEs + CISA KEV, so the divergence from the
published rank is the story, not the list. Contract
`pipeline/top25_contracts.py`; see data-contracts.md. Original candidate
note:
- **Thesis:** the official Top 25 vs what actually gets exploited.
- **Signals:** MITRE's annual Top 25 lists against CyberMon's measured
  KEV/EPSS-weighted CWE distribution (data already ingested).
- **Source:** cwe.mitre.org Top 25 archive pages (tested: reachable).
- **Feasibility:** easy-medium — annual lists are small and stable;
  could ship as a chart in CVE Ecosystem or beside bug-class inertia.

### Support-window economics (endoflife.date) — SHIPPED as module 29

Shipped 2026-11-05 as **29 · Support Windows** (`eol.html`). Source: the
API's documented bulk dump (`api/v1/products/full`, MIT, 489 products and
9,367 release cycles on 2026-11-05), one conditional GET a night instead of
~490 per-product requests: the per-product documents carry the build time,
so their ETags change on every endoflife.date deploy, and the product list
has no per-product change stamp. What held up, and what did not:

- *"Support windows keep shrinking"* holds only in part. Across every
  tracked product the pooled median window fell 42% from 2014–2016 lines
  to 2022–2024 lines, but the two periods hold different products (238
  against 436): most products were added with only their recent lines. For
  the 195 products with lines in both periods the drop is about a fifth
  (−20%; 5% product-resampling range −28% to −10%). That panel figure is
  the headline. Weighting matters: one vote per line lets Samsung's 441
  phone lines hold the panel median flat at two years, so every median
  counts each product once. Part of the panel drop is release practice,
  not shorter long-term support: the same products shipped 1,033 lines in
  2022–2024 against 817 in 2014–2016 (non-LTS kernels, MySQL innovation
  releases, Visual Studio minor channels).
- Lines with no announced end (739) are right-censored and enter
  Kaplan–Meier medians; 551 lines marked ended without a date are counted
  and excluded. A year with more than 20% open weight is drawn provisional.
- Active vs security support (168 products that list both): security
  support ends about twice as long after release (1,092 against 548 days,
  pooled), stable at 1.75–2.3× per settled year since 2017.
- Category: devices longest (6.0 years), server applications shortest
  (1.5 years), robust under resampling.
- The "current line out of support" share is small (20 of 489 products'
  newest line; 17 with no line in support) and ships as a stat, not a
  headline.

Original candidate note:
- **Thesis:** how much software the world is told to run goes
  unsupported, and support windows keep shrinking.
- **Source:** endoflife.date API (tested: 460 products, one JSON).
- **Feasibility:** easy — thinnest thesis in this group.

### CA concentration (Certificate Transparency)
- **Thesis:** the web's trust layer is consolidating into a handful of
  issuers — the CNA-concentration story, one layer down; plus the
  47-day certificate-lifetime cliff.
- **Source:** needs a feasibility pass — Cloudflare Radar API
  (free-tier key, allowed) or another stable public aggregate; raw CT
  volume is out of reach.
- **Feasibility:** medium-hard, gated on the aggregate source.

## Tier 0 — non-CVE sources, live-tested 2026-07-09

Every endpoint below was fetched and inspected on that date; record counts
and field lists are from the live responses, not documentation.

### Breach disclosure ledger (HIBP) — SHIPPED as module 05
- **Thesis:** "Dwell time is a marketing number. The public record of
  breach disclosure is measurable, and it is right here."
- **Signals:** breach→cataloguing lag (`BreachDate` → `AddedDate`) per
  year; breaches and records exposed per year; leaked data classes over
  time.
- **Source:** `https://haveibeenpwned.com/api/v3/breaches` — tested: 1,015
  breaches, no API key, fields incl. BreachDate/AddedDate/PwnCount/
  DataClasses/IsFabricated. Attribution required (HIBP).
- **Feasibility:** easy — one JSON fetch, KEV-latency storytelling pattern.

### Extortion economy, on-chain (Ransomwhere) — SHIPPED as module 06
- **Thesis:** "Ransom revenue is the one security statistic nobody can
  spin — it settles on a public ledger."
- **Signals:** confirmed payments and USD revenue per quarter; median
  payment drift; family concentration and churn.
- **Source:** `https://api.ransomwhe.re/export` — tested: 11,186 payment
  records, CC0, fields incl. family/balanceUSD/transactions.
- **Feasibility:** easy — single export, CC0 licensing. Honest caveat to
  carry: crowdsourced and verified means a *floor*, not the market.

### Taxonomy churn (MITRE ATT&CK) — SHIPPED as module 07
- **Thesis:** "The map of attacker behavior grows every release;
  detections are graded against a moving target."
- **Signals:** technique/sub-technique counts per version; added,
  deprecated, revoked per release; group/software catalog growth.
- **Source:** `github.com/mitre-attack/attack-stix-data` — tested: all 41
  enterprise versions present as STIX bundles. Whole history backfillable
  on day one; versions are immutable, so per-version stats cache cleanly
  (market-state reconstruction pattern).
- **Feasibility:** medium — STIX parsing and a version-state cache, but no
  rate-limit or licensing pain (ATT&CK terms permit use with attribution).

### The boring-hygiene index (APNIC DNSSEC validation) — SHIPPED as module 08
Live as **08 · Hygiene Index** ([hygiene.html](../site/hygiene.html)).
Source exploration found richer endpoints than the candidate note
assumed: `cgi-bin/json-table.pl?x=<code>` serves the FULL daily history
per economy (2013-10-07 onward, ~3.9 MB), so the stage is stateless; the
all-economies snapshot comes from the world-map page's inline table
(no JSON equivalent exists — parsed with a loud-failure floor). See
`pipeline/fetch_dnssec.py` and data-contracts.md.

**Verified spare data sources for Security Market v1.1** (live-tested
2026-07-09, re-verified and SHIPPED as the module's 4th and 5th lanes
2026-07-21): SEC EDGAR full-text search (free JSON API, mandatory
User-Agent header, history to 2001 — an "enterprise/investor attention"
lane) and Wikipedia Pageviews REST API (server-side monthly aggregates,
one request per term for the whole history, the most reliable API tested —
designated fallback if GDELT's rate limiting becomes intolerable).
Both lanes are stateless nightly full-window refetches; the first run
needs no special backfill step (~13 Wikipedia requests plus ~840 EDGAR
term-month cells, roughly 15–25 minutes at the polite pacing baked into
`pipeline/fetch_market.py`). Rejected: Stack Exchange (too sparse),
GitHub search (workable but rate-limit-cramped; future 6th source at
best).

House rules for any module that ships (same bar as the existing two):

1. **The subject is the industry's own machinery** — scoring systems,
   institutions, registries, markets — never individual-victim news.
2. **Open data only**, fetchable nightly by an unattended pipeline, with
   licensing that survives republication of aggregates.
3. **Auditable**: every chart gets an expandable "how this is computed"
   footnote and a binding entry in [data-contracts.md](data-contracts.md).
4. **A thesis, not a feed.** If the module can't sustain a provocative
   one-line claim that the data either proves or kills, it's not ready.

Feasibility legend: **easy** = reuses data the pipeline already ingests;
**medium** = new public source, bounded scraping; **hard** = source is messy,
rate-limited, paid, or legally delicate.

---

## Tier 1 — near-term (mostly reuses data we already ingest)

### AI as attack surface — SHIPPED as module 27 (AI Product CVEs, 2026-11-05)
- **As built:** no `CveFacts` change — an observer on the corpus pass
  reads the first affected entry's vendor/product and looks it up in
  `pipeline/ai_products.py` (154 products, every judgment call
  commented). Launch edition: 1.4% of 2025's CVEs, 3.5% of 2026's so far
  (OpenClaw alone is 677 of 2026's 3,167); three of 4,392 AI-product CVEs
  since 2023 cite an AI-specific CWE; path traversal, SSRF,
  deserialization and code injection each run at two to five times the
  year-matched baseline; 11 are on KEV against 12.2 expected at the
  baseline rate.
  Follow-ups: re-review the table as new products appear (the newest
  months undercount); WordPress/Drupal AI plugins are out as a class.
- **Thesis:** AI is becoming attack surface far faster than it is becoming
  attack capability — the inverse of the story the industry tells. Module
  21 shows exploitation speed didn't move; this would show what did.
- **Signals:** CVEs in AI/ML products and frameworks per year; their CWE
  mix against the corpus baseline (are these new bug classes or the same
  old injection and deserialization?); KEV membership rate.
- **Source:** the cvelistV5 corpus already ingested nightly — no new
  fetch. The work is an extractor change plus a classifier.
- **Feasibility:** medium. Two real costs: `CveFacts` currently carries no
  vendor/product/description strings (it deliberately stores only what the
  metrics need, and never whole records), so the streaming pass needs
  extending; and deciding what counts as an "AI product" is a curation
  problem exactly like `security_products.py`. Landmine: keyword-matching
  descriptions will over-match ("machine learning" in a changelog) — the
  defensible version classifies on vendor/product strings with a
  reviewable, commented list in-repo, and states its own recall limits.

### KEV latency ledger — SHIPPED as module 03
- **Thesis:** "By the time the government confirms it's exploited, you've
  been exposed for months."
- **Signals:** days from CVE publication to KEV listing (distribution per
  year, per vendor); remediation deadlines vs. patch availability at listing
  time; share of KEV entries that predate their own CVE record.
- **Sources:** CISA KEV JSON + cvelistV5 (both already ingested).
- **Feasibility:** easy — one new metrics builder and contract section.

### CVE program concentration — SHIPPED as module 04
- **Thesis:** "The CVE database is becoming a handful of vendors grading
  themselves at scale."
- **Signals:** CNA count over time; share of annual CVEs from the top 5/10
  CNAs (HHI-style concentration index); reserved-but-never-published rate;
  rejection rate per CNA; time from reservation to publication.
- **Sources:** cvelistV5 (already ingested — record states and CNA metadata
  are in the corpus).
- **Feasibility:** easy.

### Exploit availability lag ("time to PoC")
- **Thesis:** "The window between disclosure and public exploit code is the
  only deadline that matters, and it's shrinking."
- **Signals:** days from CVE publication to first public PoC per year;
  share of KEV entries with public PoC before KEV listing; PoC coverage by
  severity bucket (are 9.8s actually the ones that get weaponized?).
- **Sources:** Exploit-DB (public CSV mirror), Metasploit module metadata
  (GitHub), Nuclei templates repo (CVE-tagged YAML). All public git/CSV.
- **Feasibility:** medium — three small fetchers, but all are clean
  machine-readable corpora with CVE IDs attached.

---

## Tier 2 — new public sources, bounded effort

### Breach disclosure clock
- **Thesis:** "Dwell time is a marketing number; disclosure lag is a policy
  choice. Both are measurable."
- **Signals:** days from 'incident discovered' to public disclosure across
  SEC 8-K Item 1.05 filings; filings per quarter since the SEC rule;
  materiality hedging language frequency; state-registry breach counts.
- **Sources:** SEC EDGAR full-text search API (free, machine-readable);
  state AG breach registries that publish structured lists (California,
  Maine, Washington).
- **Feasibility:** medium — EDGAR is a solid API; state registries vary.

### Patch gap board
- **Thesis:** "Vendors publish CVEs when the fix ships, not when they knew.
  The gap is the story."
- **Signals:** per-vendor lag between 'first known' evidence (in-the-wild
  flags, researcher credits with dates) and advisory publication; Patch
  Tuesday load curve (CVEs per release, trending up); share of advisories
  with no CVSS vector or no CWE.
- **Sources:** cvelistV5 date fields (already ingested), Project Zero's
  public disclosure tracker (published spreadsheet), vendor CSAF feeds.
- **Feasibility:** medium — date-quality is the risk; needs a defensible
  "first known" definition per chart footnote.

### Advisory quality index — SHIPPED as module 31 (Machine-Readable Advisories)
- **Thesis:** "Security advisories are press releases with CVE numbers.
  Machine-readable ones are still the exception."
- **Signals:** CSAF adoption per vendor over time; share of advisories with
  complete CVSS vectors, CWE, affected-version ranges; VEX availability.
- **Sources:** vendor CSAF/`provider-metadata.json` endpoints (a public,
  enumerable ecosystem by design), cvelistV5 field completeness (already
  ingested — field-completeness stats need no new fetching at all).
- **Feasibility:** medium; the cvelistV5-only version is **easy** and could
  ship as a chart inside CVE Ecosystem first.
- **Shipped 2026-11-05** (`csaf.html`, `pipeline/fetch_csaf.py`,
  `pipeline/csaf_metrics.py`). Universe: the BSI CSAF Lister
  (`wid.cert-bund.de/.well-known/csaf-aggregator/aggregator.json`), the
  lister csaf.io links to: 14 providers + 1 publisher on 2026-11-05. BSI's
  aggregator (`aggregator.cert-bund.de`) mirrors 10 of them. Not listed but
  serving provider-metadata: Microsoft, Cisco, SUSE (not counted). Probe
  findings: CISA's provider-metadata answers 403 from the build network
  (Akamai; the KEV feed on the same host answers 200); Huawei's document
  host `securitybulletin.huawei.com` has `Disallow: /` and its carrier
  folders answer 401; Hitachi Energy's mirrored feed is empty; Siemens
  disallows `*.txt` (index.txt) in robots.txt and 403s `changes.csv`, so
  its ROLIE feed (1.25 MB) is read; BSI's own feed is 48 MB but its
  `changes.csv` is 0.9 MB. 12 of 15 counted, 122,714 documents (Red Hat
  106,765: 31,282 advisories + 75,483 VEX). Every sampled document's year
  folder matched its `initial_release_date`. A warm night is ~60
  requests and 10–15 MB; a cold sample ~310 document fetches (~31 MB).
- **Not done:** affected-version ranges (Red Hat lists fixed product
  versions, not ranges, so a "ranges" column would measure style, not
  completeness); listing dates (the lister keeps none — a nightly record
  of the list could start later).

### OSS supply-chain concentration — SHIPPED as module 30 (Open-Source Maintainers)
- **Thesis:** "The software everyone depends on is maintained by almost
  nobody, and the industry keeps re-discovering this annually."
- **Signals:** maintainer counts for top-N most-depended-on packages;
  OpenSSF Scorecard score distributions over time; share of critical
  packages with 2FA/signing (sigstore) adoption.
- **Sources:** deps.dev API (free, Google-operated), OpenSSF Scorecard
  public results, ecosyste.ms APIs.
- **Feasibility:** medium — APIs are good; picking a stable "top-N
  packages" universe is the methodological landmine to defuse in writing.
- **Shipped 2026-11-05.** Feasibility notes, kept for the next edition:
  - *Universe.* Raw "top N by dependents" is not defensible on its own:
    ecosyste.ms's `dependent_packages_count` counts any package that ever
    declared the dependency (any version, any kind), so spam rings inflate
    it. On 2026-11-05, 598 of the first 848 RubyGems names were generated
    `jagger_*_test`-style gems depending on each other; PyPI's top 260 held
    two rings and the `odoo` placeholder; NuGet's held `sampledependency`.
    Rule v1 keeps the first 250 by dependents that are also in the
    registry's 5,000 most-downloaded (passed over: npm 196, PyPI 7,
    crates.io 3, RubyGems 598), frozen per edition in
    `pipeline/oss_universe.json`. Go and Maven were left out: neither
    registry publishes who can publish a module. NuGet's search API lists
    owners, but its dependents ranking needs the same spam work first.
  - *Maintainer, per registry.* npm: `/-/package/<name>/collaborators`
    (write access; matched the packument's `maintainers` on 24 of 24
    packages, at 1/1000th the size: typescript's packument is 16 MB). PyPI:
    JSON API `ownership.roles` + `ownership.organization` (organisation
    teams are not listed per project; XML-RPC `package_roles` also works but
    is deprecated). crates.io: owners, users and GitHub teams. RubyGems:
    `owners.json`, which returns `[]` for organisation-managed gems
    (aws-sdk, "Managed By AWS").
  - *Not measurable from public data:* 2FA status of accounts (no registry
    publishes it); release signing is only visible as Scorecard's
    Signed-Releases, which is inconclusive for most repositories (no
    release files on GitHub). Scorecard's weekly scan omits Branch-
    Protection settings that need admin access, so that check is often
    inconclusive too. A handful of Scorecard results date from 2022; results
    older than 45 days are counted apart.
  - *Terms.* ecosyste.ms data is CC BY-SA 4.0 (attribution; adaptations
    share alike) and its API page documents public use; its ToS template
    also forbids "scripts designed to scrape", read here as aimed at the
    website, since the API is the documented interface. Selection is a
    one-off ~70 requests, never nightly. npm crawler policy: ≤ 1 req/s.
    crates.io: ≤ 1 req/s, identifying User-Agent. Scorecard API data:
    CDLA-Permissive-2.0. deps.dev (CC BY 4.0) was not needed: it offers no
    dependents ranking, and its Scorecard data mirrors the Scorecard API.
  - *Follow-ups:* a committed weekly history of the per-registry
    aggregates (the page has no time series yet); re-run the selection
    yearly as edition 2027-11 under the same rule.

---

## Tier 3 — strong theses, harder data

### Compliance clock
- **Thesis:** "Compliance frameworks now ship faster than the industry can
  implement them — regulation has its own hype curve."
- **Signals:** count of active security regulations/frameworks over time
  (NIS2, DORA, CRA, SEC rules, state privacy laws); time from enactment to
  enforcement; overlap/conflict counts across jurisdictions.
- **Sources:** EUR-Lex API, US Federal Register API, IAPP state-law tracker
  (verify licensing before use).
- **Feasibility:** hard — sources are open but heterogeneous; "count of
  frameworks" needs a rigorous inclusion rule to be defensible.

### Extortion economy ledger
- **Thesis:** "Ransomware groups publish better breach statistics than the
  industry does — because extortion requires publication."
- **Signals:** victim posts per month by group; group birth/death/rebrand
  rate; sector distribution shifts; claimed-vs-confirmed ratio where
  registries allow cross-checking.
- **Sources:** open leak-site trackers (e.g. ransomwatch/RansomLook —
  public projects with JSON output).
- **Feasibility:** medium-hard — data is public and structured, but needs
  careful editorial handling: aggregate counts only, no victim names on the
  site, and an explicit methodology note about claim inflation.

### Exposed attack surface index
- **Thesis:** "The internet's misconfiguration rate is flat no matter how
  much the industry sells."
- **Signals:** counts of exposed RDP/databases/admin panels over time;
  EOL-software share among exposed services; default-port exposure trends.
- **Sources:** Shodan facet counts (free tier is tight; paid for real use),
  Shadowserver public dashboards (free, aggregate, permissively shareable).
- **Feasibility:** hard — depends on third-party scanners' terms;
  Shadowserver's aggregate feeds are the realistic path.

### Security research attention curve
- **Thesis:** "Research follows fashion. The bugs don't."
- **Signals:** vulnerability-class distribution in conference talks
  (Black Hat/DEF CON/USENIX archives) vs. actual CWE distribution in
  published CVEs; lag between research wave and exploitation wave.
- **Sources:** conference archive pages (public), cvelistV5 CWE data
  (already ingested).
- **Feasibility:** medium-hard — archive scraping is bounded, but talk
  classification needs a documented, reproducible taxonomy.

---

## Non-goals (deliberately excluded)

- **Individual CVE news, IOC feeds, victim naming** — CyberMon is meta;
  other sites do feeds.
- **Anything requiring paid or ToS-restricted data** (Crunchbase, Gartner,
  commercial threat intel) — every number must be reproducible by a
  stranger with `git clone` and zero API budget (a free-tier key at most).
- **Live scanning or probing** — CyberMon consumes published data; it never
  touches other people's infrastructure.
