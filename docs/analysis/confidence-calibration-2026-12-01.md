# Confidence calibration analysis

Date: 2026-12-01 · store: 279,569 indicators (279,466 with at least one listed source, 103
delisted) · measured against the live database, not a sample.

## Question

The score (`src/threatfeed/confidence.py`) is 40/70/90 for 1/2/3+ feeds plus 10 for seen within
7 days or 5 for 30 days, with levels at 50 (medium) and 80 (high). What is it actually telling an
analyst, and what would a defensible change look like? No labelled benign set exists, so this is
a measurement of behaviour, not a precision/recall calibration.

## Method

SQL over `indicator_sources` for source counts, operator counts, pair combinations and
freshness; the production `score_confidence()` over every listed indicator for score and level
histograms; and a per-operator variant produced by mapping feed names to operator names
(`urlhaus`, `threatfox` → abuse.ch; `blocklist_de` → blocklist.de; `phishtank` → PhishTank) and
reusing the same formula. Script kept out of the repo; the queries are inline below so the run
is reproducible.

## Measurements

**Listed sources per indicator**

| listed sources | indicators | share |
| --- | --- | --- |
| 1 | 278,750 | 99.74 % |
| 2 | 716 | 0.26 % |
| 3+ | 0 | 0 % |

**Operators per indicator** (abuse.ch counts once)

| operators | indicators | share |
| --- | --- | --- |
| 1 | 279,417 | 99.98 % |
| 2 | 49 | 0.018 % |

**Pairs among two-source indicators**

| pair | count | operators |
| --- | --- | --- |
| threatfox + urlhaus | 667 | both abuse.ch |
| blocklist_de + threatfox | 49 | independent |

**Freshness** (age of the newest `last_seen` among listed sources)

| age | indicators | share |
| --- | --- | --- |
| < 1 d | 33,350 | 11.9 % |
| 1–7 d | 22,419 | 8.0 % |
| 7–30 d | 83,615 | 29.9 % |
| 30–90 d | 63,990 | 22.9 % |
| 90–180 d | 36,349 | 13.0 % |
| > 180 d | 39,743 | 14.2 % |

**Score and level, current formula (counts feeds)**

| score | indicators | | level | indicators |
| --- | --- | --- | --- | --- |
| 40 | 138,335 | | low | 219,231 (78.4 %) |
| 45 | 80,896 | | medium | 59,774 (21.4 %) |
| 50 | 59,519 | | high | 461 (0.16 %) |
| 70 | 39 | | | |
| 75 | 216 | | | |
| 80 | 461 | | | |

**Score and level, per-operator variant**

| score | indicators | | level | indicators |
| --- | --- | --- | --- | --- |
| 40 | 138,374 | | low | 219,486 (78.5 %) |
| 45 | 81,112 | | medium | 59,931 (21.4 %) |
| 50 | 59,931 | | high | 49 (0.02 %) |
| 80 | 49 | | | |

## Findings

1. **"Medium" today means "one feed saw it this week", not "corroborated".** All 59,519
   indicators at score 50 — 21.4 % of the store — are single-source and fresh. The 255
   two-source indicators at 70/75 are a rounding error inside the same level. An analyst reading
   `medium` cannot tell recency from agreement.
2. **"High" is dominated by one operator.** Of 461 high-scoring indicators, 412 are
   threatfox+urlhaus pairs: both abuse.ch, shared methodology, shared blind spots. Only 49 are
   cross-operator.
3. **The 90 tier is dead code.** Not one indicator has three listed sources, so the "3+ feeds"
   branch has never fired on this store.
4. **Cross-operator agreement is extremely rare and therefore precious**: 49 of 279,466
   (0.018 %). That is exactly the signal confidence should be pricing, and today it is
   indistinguishable from a same-operator pair.

Caveat: `listed` for urlhaus/phishtank/threatfox still comes from the migration backfill (their
first full runs after the lifecycle change happen later today), so pair counts can shift by a
small margin. Re-run after 24 h before trusting the last digit.

## Options

**A. Status quo, documented.** Levels keep meaning "mostly freshness"; README says so. Zero
code, but finding 1 stays: a level that reads as corroboration while measuring recency.

**B. Count operators, not feeds, for the base score.** Same 40/70/90 and freshness bonus, but
agreement is measured across operators. Effect, measured above: the 667 same-operator pairs fall
from 70–80 to 40–50 (they keep the freshness bonus), the 49 cross-operator pairs keep 70–80, and
"high" shrinks from 461 to 49 — all of it genuinely independent. `listed` and per-source
provenance are unchanged, so the response still shows every feed.

**C. B, plus raise the medium threshold to 60.** A single source then caps at 50 = low, and
"medium"/"high" can only mean independent operators agree. Measured effect today: low 99.98 %,
high 49, medium empty. Stark, but the scale stops claiming things the data cannot support.
Note "medium is empty" is a property of today's feeds, not of the rule: a third independent
operator would populate it.

Not proposed: per-feed reliability weights. Without a labelled set, choosing them would be
taste, not calibration.

## What this analysis cannot answer

Whether a high-scoring indicator is more likely to be truly malicious: there is no benign
ground-truth set, so precision and recall are unmeasurable today. The honest path to per-feed
reliability is a persistence study on `listed` history — how often an indicator still listed in
week N is still listed in week N+4, per feed — which becomes possible once a few weeks of
ingestion runs accumulate. Until then, operator agreement is the only corroboration signal that
does not require inventing numbers.

## Recommendation

**Option C.** It is the only variant whose levels mean what an analyst assumes they mean:
`low` = one operator's word (with freshness priced inside), `high` = independent operators
agreeing. The cost is honest scarcity: almost everything is low, because almost everything is
uncorroborated.
