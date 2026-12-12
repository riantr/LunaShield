#!/usr/bin/env python3
"""Write a QA round's results as the corpus documents MAKED reads.

The flywheel's **Experience** is the QA result, and MAKED reads a corpus of
documents. So each result becomes one document: its own text carries the
verdict the round's reading reached, and the mapping table matches on that
marker, so a document's meaning cannot be changed by the prose around it.

The machine's five-domain cycle was measured by walking it (the road out of
each domain's anchor is ONE slot): M act -> D hold -> E hold -> A unveil ->
K feedback -> M. A document is therefore read in the PHASE that owns it, and
the documents are emitted in phase order, so the loop walks the cycle instead
of standing on it. The document says which slot it drives.

The vocabulary of a document is CONTROLLED. The mapping table matches by
substring and the first rule that matches wins, so a reason that happened to
contain another rule's word would silently move the document to another slot.
The marker line is therefore the only thing the table keys on for a finding,
and the prose below it avoids the other rules' words.

Usage:
  python scripts/qa/flywheel/write_experience.py --out <dir> \\
      --findings <sweep.tsv> --classes <classes.txt> \\
      --verdicts <verdicts.tsv> [<verdicts.tsv> ...]
"""
import argparse
import os

MARKER = {
    "1": "true positive",
    "2": "false positive",
    "3": "by design",
}

MEANING = {
    "true positive": (
        "The round read this site's code and judged the finding real. The "
        "scanned project owes a change, and the report is the receipt."
    ),
    "false positive": (
        "The round read this site's code and judged the scanner's verdict "
        "wrong here. The Model owes the change, not the scanned project."
    ),
    "by design": (
        "The round read this site's code and judged that nothing is wrong "
        "here: the site is deliberate, or the rule is reporting the tool's "
        "own architecture. Nothing is owed."
    ),
    "not judged": (
        "The site is a fixture of the rule pack itself, or of a sibling "
        "project's own rule pack. The rule firing here is the rule working, "
        "so there was nothing to judge."
    ),
}

# The slot each verdict drives, and the phase that owns the slot.
SLOT_OF_VERDICT = {
    "true positive": "unveil",   # the Attack reveals a real defect
    "false positive": "act",     # the Model has to act: its verdict was wrong
    "by design": "hold",         # the Experience absorbs it: nothing is owed
    "not judged": "hold",
}

PHASE_OF_SLOT = {
    "act": 0,         # M: the Model has to act
    "occasion": 1,    # D: the Data is the situation given
    "cobeing": 1,     # D: the Data and the peer together
    "hold": 2,        # E: the Experience is absorbed
    "unveil": 3,      # A: the Attack reveals
    "feedback": 4,    # K: the Knowledge is fed back
    "antecedent": 4,
}

MEASUREMENTS = [
    (
        "measurement-corpus-sweep.md",
        "occasion",
        """# The sweep over the corpus

CLASS: measurement
SLOT: occasion

The published scanner at its latest version was run over the whole corpus
in three modes: the AST-only view, the view that annotates the confidence,
and the view that prunes what the analysis refuses. The three counts are
159, 159 and 131 findings over 70 trees.

The corpus was snapshotted before the first run and after the last one, and
the two snapshots are identical line for line: every tree kept the same
file count and the same newest modification time, so the three runs saw one
fixed corpus and the counts are comparable with each other.
""",
    ),
    (
        "measurement-peer-ground-truth.md",
        "cobeing",
        """# The peer's own ground truth

CLASS: measurement
SLOT: cobeing

One tree in the corpus carries a labelled set: the sibling scanner's own
false-positive subset, ten files declared safe and four declared vulnerable,
with a script that measures the false-positive rate in two policies.

Against that labelled set this scanner scores ten false positives and four
true positives in the AST-only view, and zero false positives and four true
positives in the view that prunes what the analysis refuses. The peer's own
gate asks for the second rate to be strictly lower than the first and to be
at most one in ten, and both hold.

This is the only labelled ground truth in the corpus. Every other verdict
this round reached came from reading the code.
""",
    ),
    (
        "measurement-false-positive-class.md",
        "feedback",
        """# The size of the false-positive class

CLASS: measurement
SLOT: feedback

One rule accounts for most of the noise: the path-traversal rule for the
MoonBit filesystem reads. It fired 41 times over the corpus. All 41 sites
were read, by two readers working independently, and all 41 are wrong.

The engine confirmed 32 of them with its highest confidence. The reason is
in the engine's own model: a value that enters a function from outside is
treated as untrusted by definition, so a parameter that the caller filled
from its own command line is read as an attacker's value.
""",
    ),
    (
        "measurement-blind-spot.md",
        "unveil",
        """# What this round did not cover

CLASS: measurement
SLOT: unveil

The trust anchor this round introduces is per file: a file that shows no
attacker input of its own treats what enters its functions as the operator's.
A function that receives attacker data from another file, in a file that has
no attacker input of its own, is outside what that anchor can see, and this
round did not measure how often that shape occurs.

The round also did not read every one of the 159 sites line by line. The 78
sites that sit in rule-pack fixtures were classified from the fixture layout
rather than read, and the four sites that sit in the peer's labelled subset
were taken from that label rather than read.
""",
    ),
    (
        "measurement-change-the-model-owes.md",
        "act",
        """# The change the Model owes

CLASS: measurement
SLOT: act

The trust anchor the manifest now carries says WHO controls a value: the
operator, or an attacker. The engine reads a value that entered a function
as untrusted only when the file itself shows an attacker surface, and the
path and spawn rules refuse a value the operator controls.

The rule that reads an argument that is not a literal stays as it is. Its
premise is the operator's own convention, and this round measured what that
premise costs rather than changing it on the strength of one sweep.
""",
    ),
    (
        "measurement-corpus-side.md",
        "act",
        """# What the corpus owes

CLASS: measurement
SLOT: act

The scanned projects were read where the scanner pointed, and the projects
owe nothing: of the 56 sites that were read in the projects' own code, none
was a real defect of the reported kind.

The four sites that are real defects belong to the peer's labelled subset,
and they are real because the label says so, not because the corpus has a
defect. The corpus is clean; the noise was in the Model.
""",
    ),
]


def read_findings(path):
    rows = []
    for line in open(path, encoding="utf-8").read().splitlines():
        if not line.strip():
            continue
        p = line.split("\t")
        if len(p) < 6:
            continue
        rows.append((p[0], p[1], p[2], p[3], p[4], p[5]))
    return rows


def read_classes(path):
    table = {}
    for line in open(path, encoding="utf-8").read().splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        table[(parts[1], parts[3])] = parts[0]
    return table


def read_verdicts(paths):
    table = {}
    for path in paths:
        for line in open(path, encoding="utf-8").read().splitlines():
            if not line.strip() or line.startswith("tree\t"):
                continue
            p = line.split("\t")
            if len(p) < 6:
                continue
            table[(p[0], p[1], p[2], p[3])] = (p[4], p[5])
    return table


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, help="where to write the documents")
    ap.add_argument("--findings", required=True)
    ap.add_argument("--classes", required=True)
    ap.add_argument("--verdicts", nargs="+", required=True)
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    cls_of = read_classes(args.classes)
    verdicts = read_verdicts(args.verdicts)
    rows = read_findings(args.findings)

    counts = {"true positive": 0, "false positive": 0, "by design": 0, "not judged": 0}
    docs = []
    for tree, rule, path, lineno, col, conf in rows:
        cl = cls_of.get((tree, path), "other")
        found = verdicts.get((tree, rule, path, lineno))
        if found is None:
            reason = ""
            marker = "not judged"
        else:
            verdict, reason = found
            marker = MARKER.get(verdict, "not judged")
        counts[marker] += 1
        safe = ("%s__%s__%s__%s" % (tree, rule, path.replace("/", "_"), lineno)).replace(" ", "_")
        title = "%s %s %s:%s" % (tree, rule, path, lineno)
        slot = SLOT_OF_VERDICT[marker]
        body = """# {title}

TREE: {tree}
RULE: {rule}
PATH: {path}
LINE: {line}
COLUMN: {col}
CONFIDENCE: {conf}
CLASS: {cls}
VERDICT: {marker}
SLOT: {slot}

{reason}

{meaning}
""".format(title=title, tree=tree, rule=rule, path=path, line=lineno, col=col,
           conf=conf, cls=cl, marker=marker, slot=slot,
           reason=reason if reason else "(no reading needed)",
           meaning=MEANING[marker])
        docs.append((PHASE_OF_SLOT[slot], safe, body))

    for name, slot, body in MEASUREMENTS:
        docs.append((PHASE_OF_SLOT.get(slot, 4), name, body))

    # Phase order first, and inside a phase the order the findings came in. The
    # documents are then read ROUND ROBIN over the phases: the loop advances one
    # domain per step, so the phase that is being read has to be the phase the
    # loop is standing in, and a phase's documents have to arrive one at a time.
    docs.sort(key=lambda d: d[0])
    by_phase = {}
    for d in docs:
        by_phase.setdefault(d[0], []).append(d)
    ordered = []
    phase_ids = sorted(by_phase)
    while any(by_phase[p] for p in phase_ids):
        for p in phase_ids:
            if by_phase[p]:
                ordered.append(by_phase[p].pop(0))
    for i, (phase, safe, body) in enumerate(ordered):
        with open(os.path.join(args.out, "%04d__%s.md" % (i, safe)), "w",
                  encoding="utf-8", newline="\n") as fh:
            fh.write(body)

    print("documents: %d findings + %d measurements -> %s"
          % (len(rows), len(MEASUREMENTS), args.out))
    for k in sorted(counts):
        print("  %-16s %d" % (k, counts[k]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
