# The taint probe corpus

These probes are the **end-to-end half** of the taint measurement. The unit
tests in `libs/taint` drive the analysis with a hand-made spec and hand-made
sources; these drive it with the **real** `taint.json` and the **real** rule
pack — the half a unit test cannot reach, because the rule pack decides
whether the rule fires at all and the manifest decides what counts as a
source.

That gap was not academic: MoonBit's sanitizer was invisible for three rounds
because the unit tests' hand-made spec had **no MoonBit sanitizer in it**, so
no unit test could have noticed that the engine never collected one.

## The shape of a probe

A probe is a **directory** holding one file, because the scan CLI skips a
target that is a single file ("0 scanned, 1 skipped"). The directory's name is
the probe's name, and the group it sits in says what it measures:

| the group | what it measures |
| --- | --- |
| `param` | a **parameter** is a source, whatever it is called |
| `hop` | one hop, per grammar |
| `moonbit` | MoonBit's own shapes |
| `generic` | a generic function's type parameters |
| `copy` | how far the copy goes, and what a call writes into |
| `source` | what the manifest's per-language **name list** decides |
| `fp` | a name that says PATH is not a name that says USER INPUT |
| `sanitize` | the sanitizer must be visible to the analysis |

## Running them

```sh
python scripts/qa/gen_taint_probes.py          # regenerate; the generator owns this directory
python scripts/qa/run_taint_probes.py           # the table
python scripts/qa/run_taint_probes.py --expect scripts/qa/taint/expected.tsv   # and the check
```

The table has one row per probe and two columns: the rules the probe's
**report** carries, and the rules that survive **strict**. So the pair
answers one question per probe — does the finding survive the taint
analysis? — and `expected.tsv` is the table the tree must keep producing.

**The probes are not in the gate.** `scripts/verify.sh` is **14 steps** and
its contract is the order of those steps; adding a fifteenth is a decision
about the gate, not about the taint analysis. The gate's protection of the
taint engine is the unit suite (`libs/taint`), and the probes are the
measurement the QA ledger cites.

## The corpus is generated

`scripts/qa/gen_taint_probes.py` holds the probes and **owns the directory**:
it writes every probe and deletes the ones it no longer produces. A probe
that was renamed leaves its old directory behind otherwise, and a stale probe
is a probe that still runs and still measures something nobody reads any
more. Edit the generator, not the fixture.
