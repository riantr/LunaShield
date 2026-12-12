# The QA flywheel's helpers

These scripts are the **measurement half** of a QA round: they turn "the
scanner said something" into a comparison that can be checked. They live here
because a round that cannot be reproduced is a round that cannot be
corrected.

The round they were written for is the **12-12 round**, and its own evidence
is in [`docs/qa/flywheel-2026-12-12/`](../../../docs/qa/flywheel-2026-12-12/):
the two sweeps it compared, the judge's verdicts, the corpus snapshot and the
**165** documents it drove through MAKED.

| the script | what it does |
| --- | --- |
| `snapshot_corpus.py` | one line per tree -- its file count and its newest mtime -- so an A/B over a **live** corpus is a measurement. `--compare` says whether the corpus moved. |
| `ab_diff.py` | two sweeps compared **row by row**: what was added, what was removed, what moved its confidence. A count is not a comparison. |
| `check_pruned.py` | the findings a change **pruned**, cross-checked against the judge's verdicts. A pruned true positive is an exit code of **1**. |
| `peer_benchmark.py` | a scanner against the sibling scanner's **labelled** truth set, with that set's own gate: P2's false-positive rate at most **0.10** and strictly below P1's, and every VULNERABLE file still detected. |
| `classify_sites.py` | every finding classified by what the site **is** -- a fixture, an example, a benchmark, product code -- so the judgement is made on a checkable rule. |
| `judge_fixtures.py` | the sites a path rule only **classified**, judged: a fixture of the pack is judged by the pack's own `expected.json`, and a cross-firing is read and checked against the rule's own predicates. It reproduces the whole verdict table, so the table can be checked byte for byte. |
| `check_unjudged_ledger.py` | the ledger's own claims about those sites, asserted from **both sides**: the corpus tree has to produce the number, and the ledger has to still say it. |
| `write_experience.py` | the round's results written as the documents MAKED reads, one per finding, each carrying the verdict the round's reading reached. |
| `maked_record.py` | the MAKED half read from the machine's **own records** -- the session, the ring, the outcome tally, the stopping point. MAKED owns the database; this reads it. |
| `check_maked_ledger.py` | the MAKED numbers the ledger states, asserted from **both sides**: the record has to produce the number, and the ledger has to still say it. |

## The order a round runs in

```sh
# 1. the Attack: the PUBLISHED artifact over the corpus, three modes
for m in report strict off; do
  python scripts/qa/sweep_corpus.py --corpus 'D:/src/WorkBuddy' --taint $m \
    --exe .tmp-fp/pub-0410.cmd --out .tmp-fp/before-$m.tsv
done

# 2. the corpus snapshot -- BEFORE anything is measured
python scripts/qa/flywheel/snapshot_corpus.py --corpus 'D:/src/WorkBuddy' \
    --out .tmp-fp/corpus-before.txt

# 3. the Model side: this tree's build, the same corpus, the same three modes
moon build --target native apps/scan
for m in report strict off; do
  python scripts/qa/sweep_corpus.py --corpus 'D:/src/WorkBuddy' --taint $m \
    --exe _build/native/debug/build/apps/scan/scan.exe --out .tmp-fp/after-$m.tsv
done

# 4. the corpus snapshot again -- it must NOT have moved
python scripts/qa/flywheel/snapshot_corpus.py --corpus 'D:/src/WorkBuddy' \
    --out .tmp-fp/corpus-after.txt --compare .tmp-fp/corpus-before.txt

# 5. the comparison, row by row
python scripts/qa/flywheel/ab_diff.py .tmp-fp/before-strict.tsv .tmp-fp/after-strict.tsv

# 6. what was pruned, against the judge's verdicts
python scripts/qa/flywheel/check_pruned.py .tmp-fp/before-strict.tsv \
    .tmp-fp/after-strict.tsv \
    --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv

# 7. the peer's labelled corpus, with its own gate
python scripts/qa/flywheel/peer_benchmark.py --label flywheel \
    --scanner .tmp-fp/pub-0410.cmd _build/native/debug/build/apps/scan/scan.exe

# 8. the documents the round drove
python scripts/qa/flywheel/classify_sites.py \
    --findings .tmp-fp/before-report.tsv --out .tmp-fp/classes.txt
python scripts/qa/flywheel/write_experience.py --out .tmp-fp/exp-docs \
    --findings .tmp-fp/before-report.tsv --classes .tmp-fp/classes.txt \
    --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv

# 9. the sites a path rule only CLASSIFIED, judged -- and the whole table
#    reproduced, so it can be checked byte for byte
python scripts/qa/flywheel/judge_fixtures.py \
    --corpus 'D:/src/WorkBuddy' \
    --sweep docs/qa/flywheel-2026-12-12/sweep-0.4.10-report.tsv \
    --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv \
    --out .tmp-fp/verdicts-full.tsv
python scripts/qa/flywheel/judge_fixtures.py \
    --corpus 'D:/src/WorkBuddy' \
    --sweep docs/qa/flywheel-2026-12-12/sweep-0.4.10-report.tsv \
    --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv \
    --check docs/qa/flywheel-2026-12-12/verdicts-full.tsv
python scripts/qa/flywheel/check_unjudged_ledger.py \
    --corpus 'D:/src/WorkBuddy' \
    --ledger docs/qa/LUNASHIELD_REPORT.md
```

## The probe

`probe-crossfile/` is two files that measure what the trust anchor **costs**.
`a-caller.js` reads `req.query` and hands it to `b-helper.js`, which calls
`fs.readFile`; the helper shows no attacker input of its own, so the anchor
reads the value as the operator's and the path sink refuses it.

```sh
moonx riantr/LunaShield@0.4.10 scripts/qa/flywheel/probe-crossfile \
  --taint strict --format json --out .tmp-fp/probe-old --fail-on never
_build/native/debug/build/apps/scan/scan.exe scripts/qa/flywheel/probe-crossfile \
  --taint strict --format json --out .tmp-fp/probe-new --fail-on never
```

MEASURED: the published artifact reports **1** finding and the current build
reports **0**. That is the price of the false positives the anchor removes,
and it is written down rather than left to be found.
