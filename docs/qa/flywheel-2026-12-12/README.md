# The 12-12 QA flywheel — the round's raw evidence

This directory holds the **raw records** of the QA flywheel round that
[the QA ledger](../../LUNASHIELD_REPORT.md) writes up. The ledger is the
narrative; this is the material it is made of, so every number quoted there
can be checked against a file here rather than taken on trust.

The round's five roles, and where each one's output landed:

| the role | what it was | where it is |
| --- | --- | --- |
| **Model** | this scanner, `riantr/LunaShield` | the tree |
| **Data** | the **70** trees under `D:/src/WorkBuddy` | the corpus, not copied here |
| **Attack** | the **published 0.4.10** artifact, through `moonx` | `sweep-0.4.10-*.tsv` |
| **Experience** | **165** documents, one per finding plus the measurements | `experience/` |
| **Knowledge** | the analysis of them, which became the trust anchor | the tree, and the ledger |

## The files

| the file | what it is |
| --- | --- |
| `sweep-0.4.10-report.tsv` | the Attack's output, `--taint report` — **159** findings |
| `sweep-0.4.10-strict.tsv` | the Attack's output, `--taint strict` — **131** findings |
| `sweep-0.4.10-off.tsv` | the Attack's output, `--taint off` — **159** findings |
| `sweep-0.4.11-report.tsv` | this tree's build, `--taint report` — **159** findings |
| `sweep-0.4.11-strict.tsv` | this tree's build, `--taint strict` — **105** findings |
| `sweep-0.4.11-off.tsv` | this tree's build, `--taint off` — **159** findings |
| `verdicts.tsv` | the judge's reading of the **81** sites the round read by hand |
| `verdicts-full.tsv` | the same table with the remaining **78** judged — all **159** sites |
| `corpus-snapshot.txt` | every tree's newest mtime and file count, after the last scan |
| `experience/` | the **165** documents MAKED drove |

A sweep row is `tree`, `rule`, `path`, `line`, `column`, `confidence`, tab
separated. A verdict row is `tree`, `rule`, `path`, `line`, `verdict`,
`reason`, tab separated, and the verdict is **1** (a true positive),
**2** (a false positive) or **3** (intentional — a deliberately vulnerable
sample).

**The 78 the round left unjudged.** `verdicts.tsv` covers the **81** sites
the round read; the other **78** were classified by a path rule and not
judged. `verdicts-full.tsv` is the complete table: the same **81** rows
kept exactly as they were written, plus the **78** judged by the corpus
tree's own `expected.json` (a fixture of the rule pack is judged by the
pack's own declaration of what it is for) and by reading the four
cross-firings. MEASURED, the tally over all **159** findings is **4** true
positives, **57** false positives and **98** intentional. The ledger's
12-12 section says so.

## The three comparisons that matter

A **count** is not a comparison: 159 findings before and 159 after can be 159
different findings. The comparison is on the site key — tree, rule, path,
line, column — and it comes out three ways:

- **added** — a site that is in the new sweep and not in the old one;
- **removed** — a site that was in the old sweep and not in the new one;
- **moved** — the same site with a different confidence.

MEASURED over the **same** corpus (the snapshot in `corpus-snapshot.txt` is
byte-identical across both sweeps):

| the mode | the difference |
| --- | --- |
| `--taint off` | **0** added, **0** removed, **0** moved — the default does not move |
| `--taint report` | **24** sites `high` → `low`, and **2** files report a different line for the same rule |
| `--taint strict` | **26** removed, **0** added, **0** moved |

**All 26 of the removed sites are verdict 2** — false positives. No true
positive was removed, and the **4** true positives survive as `high`.

## Reproducing

**The reproduce block writes to a scratch directory, never over the committed
evidence.** The tables in this directory ARE the round's measurements; a
re-run that overwrote them would destroy the record it is checking.

The wrapper the Attack needs: `sweep_corpus.py` passes the target first, and
`moonx` wants the module coordinate in front of it, so the coordinate goes
into a wrapper:

```sh
# the wrapper: the published artifact as the Attack
printf '@echo off\r\nmoonx riantr/LunaShield@0.4.10 %%*\r\n' > .tmp-fp/pub-0410.cmd

# the Attack: the PUBLISHED artifact, three modes
for m in report strict off; do
  python scripts/qa/sweep_corpus.py --corpus 'D:/src/WorkBuddy' --taint $m \
    --exe .tmp-fp/pub-0410.cmd --out .tmp-fp/before-$m.tsv
done

# the Model side: this tree's build, the same corpus, the same three modes
moon build --target native apps/scan
for m in report strict off; do
  python scripts/qa/sweep_corpus.py --corpus 'D:/src/WorkBuddy' --taint $m \
    --exe _build/native/debug/build/apps/scan/scan.exe \
    --out .tmp-fp/after-$m.tsv
done

# the corpus snapshot -- BEFORE anything is measured, and again after
python scripts/qa/flywheel/snapshot_corpus.py --corpus 'D:/src/WorkBuddy' \
  --out .tmp-fp/corpus-before.txt
python scripts/qa/flywheel/snapshot_corpus.py --corpus 'D:/src/WorkBuddy' \
  --out .tmp-fp/corpus-after.txt --compare .tmp-fp/corpus-before.txt

# the A/B, row by row, and what was pruned against the judge's verdicts
python scripts/qa/flywheel/ab_diff.py .tmp-fp/before-strict.tsv .tmp-fp/after-strict.tsv
python scripts/qa/flywheel/check_pruned.py .tmp-fp/before-strict.tsv \
  .tmp-fp/after-strict.tsv --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv
```

**The corpus path.** The goal this round served names
`D:/src/Workbuddy/Projects`, and that path **does not exist**: the trees sit
directly under `D:\src\Workbuddy` (`D:\src\WorkBuddy` — the same directory,
Windows being case-insensitive). MEASURED, the corpus holds **70** trees, and
`corpus-snapshot.txt` carries one line per tree. The ledger says so in the
**12-06** and **12-11** sections as well, because the corpus is not a fixed
corpus: trees arrive and leave.

The MAKED side is configured by `research/qa-flywheel.yaml` (the mapping
table) and `research/qa-flywheel-corpus.yaml` (the corpus pointer) in the
MAKED tree; the corpus pointer names `experience/` in this directory, so the
**165** documents MAKED drove are the ones here.

**One document is older than the round's last measurement.**
`experience/0017__measurement-blind-spot.md.md` says the round "did not
measure how often" the cross-file shape occurs. That was true when MAKED
drove the documents — it is the record of what was known then — and the round
measured it afterwards: a two-file probe, the published artifact reporting
**1** finding and this build reporting **0**. The documents are kept as they
were driven, because they are what the machine read; the ledger's §6.3
carries the measurement that followed.

(The measurement documents carry a doubled `.md.md`, because the generator
appends the suffix to a name that already has one. The names are kept as
they were driven; renaming them would change the set the machine read.)

## The generator reproduces these documents

The committed generator reproduces the committed set byte for byte, so the
round is not a reading of a file nothing can rebuild:

```sh
python scripts/qa/flywheel/classify_sites.py \
  --findings docs/qa/flywheel-2026-12-12/sweep-0.4.10-report.tsv \
  --out .tmp-fp/classes.txt
python scripts/qa/flywheel/write_experience.py --out .tmp-fp/exp-docs \
  --findings docs/qa/flywheel-2026-12-12/sweep-0.4.10-report.tsv \
  --classes .tmp-fp/classes.txt \
  --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv
# then compare .tmp-fp/exp-docs with docs/qa/flywheel-2026-12-12/experience
```

MEASURED: **165** documents regenerated, **0** differing.

**The generator uses `verdicts.tsv`, not `verdicts-full.tsv`, on purpose.**
**78** of the **165** documents carry `VERDICT: not judged`, because that
was the state when MAKED drove them; their own text already says the site
is "a fixture of the rule pack itself … the rule firing here is the rule
working". The verdict now exists in `verdicts-full.tsv`, but the documents
are **kept as they were driven** — they are what the machine read, the
corpus pointer names that directory, and regenerating them against the
complete table would change the set the machine read.

**Judging the 78, and the ledger's claims about them:**

```sh
python scripts/qa/flywheel/judge_fixtures.py \
  --corpus 'D:/src/WorkBuddy' \
  --sweep docs/qa/flywheel-2026-12-12/sweep-0.4.10-report.tsv \
  --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv \
  --check docs/qa/flywheel-2026-12-12/verdicts-full.tsv
python scripts/qa/flywheel/check_unjudged_ledger.py \
  --corpus 'D:/src/WorkBuddy' \
  --ledger docs/qa/LUNASHIELD_REPORT.md
```
