#!/usr/bin/env python3
"""The MAKED numbers the QA ledger states, asserted against MAKED's records.

A ledger that states a number is a claim, and a claim that nobody checked
against the record is a number that can be wrong. This checks the claims of
the MAKED half of the 12-12 round **from both sides**:

  * the ledger must literally contain the wording of each claim, so the
    checker and the ledger cannot drift apart; and
  * MAKED's own database must produce that number, so the wording cannot
    drift away from the record.

Both sides must hold. A claim whose wording is gone fails, and a claim whose
number the record contradicts fails, and the exit code is **1** either way.

Usage:
  python scripts/qa/flywheel/check_maked_ledger.py \\
      --db 'D:/src/MiniMax/Projects/MoonBit/MAKED/maked.db' \\
      --ledger docs/qa/LUNASHIELD_REPORT.md

The MAKED project moved on 2026-12-14: it now sits at
`D:/src/MiniMax/Projects/MoonBit/MAKED/`, where the ledger's numbers were
re-verified (ALL CLAIMS HOLD). A path that still says `MAKED_moonbit` is
stale, and a missing database is reported as a missing INPUT -- never as a
passing check.
"""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

DEFAULT_DB = r"D:\src\MiniMax\Projects\MoonBit\MAKED\maked.db"
DEFAULT_LEDGER = "docs/qa/LUNASHIELD_REPORT.md"

# The ledger writes these; the source stays ASCII.
ARROW = "\u2192"      # ->
ENDASH = "\u2013"     # -
EMDASH = "\u2014"     # --

# The claims, as the ledger words them. The text is matched with the
# whitespace collapsed, so a claim survives a re-wrap of the prose.
CLAIMS = [
    ("the steps",
     "| the steps | **165** |"),
    ("the session",
     '| the session | id **1**, name "First exploration", mode `structured`, head step **165** |'),
    ("the model",
     "| the model | `MAKED (pyroduct)` |"),
    ("the span",
     "| the session's span | `2026-12-12T04:01:53Z` " + ARROW + " `2026-12-12T04:02:07Z` |"),
    ("the ring's first step",
     "| 1 | M / `act` | **Moved** | Standing " + ARROW + " Freedom |"),
    ("the ring's second step",
     "| 2 | D / `occasion` | No-way | Encounter " + ARROW + " Encounter |"),
    ("the ring's third step",
     "| 3 | D / `hold` | **Converge** | Encounter " + ARROW + " Encounter |"),
    ("the ring's fourth to seventh steps",
     "| 4" + ENDASH + "7 | E / `unveil`, `feedback`, `act`, `cobeing` | No-way | Honor " + ARROW + " Honor |"),
    ("the ring's eighth step",
     "| 8 | E / `hold` | **Moved** | Honor " + ARROW + " Habit |"),
    ("the ring's ninth step",
     "| 9 | A / `unveil` | **Moved** | Evil " + ARROW + " Shame |"),
    ("the ring's tenth step",
     "| 10 | K / `act` | **Converge** | Cultivation " + ARROW + " Cultivation |"),
    ("the ring's last stretch",
     "**steps 11 to 165** are all at **M / Freedom**, all `No-way`, and all with "
     "**`undecided = 1`** " + EMDASH + " that is **155** steps carrying the flag, "
     "and the first ten do not."),
    ("the five domains",
     "**M** = Model, **D** = Data, **E** = Experience, **A** = Attack, **K** = Knowledge"),
    ("the stopping point's slot",
     "`available = occasion`"),
    ("the stopping point's blocked slots",
     "`blocked = orientation,antecedent,act,feedback,hold,cobeing,unveil`"),
    ("the stopping point's detail",
     "`No road from Freedom through Holding`"),
    ("the old pair, kept as it was measured",
     "**4** steps advanced and **162** had no path or were undetermined"),
    ("the corrected tally, block",
     "| `No-way` | `block` | **160** |"),
    ("the corrected tally, moved",
     "| `Moved` | `moved` | **3** |"),
    ("the corrected tally, same",
     "| `Converge` | `same` | **2** |"),
    ("the two sums",
     "4 + 162 = **166**, and there are **165** steps. The corrected tally adds up: "
     "3 + 2 + 160 = **165**."),
]


def norm(text):
    """Collapse every whitespace run to a single space."""
    return " ".join(text.split())


def measure(db_path):
    con = sqlite3.connect(str(db_path))
    cur = con.cursor()

    rows = cur.execute(
        "select id, domain, slot, outcome, position_before, position_after, undecided, "
        "available, blocked, detail from session_steps order by id"
    ).fetchall()
    by_id = {r[0]: r for r in rows}

    tally = dict(
        (k, n) for k, n in cur.execute(
            "select outcome_kind, count(*) from session_steps group by outcome_kind"
        ).fetchall()
    )

    sess = cur.execute(
        "select id, name, mode, head_step_id, model, created_at, updated_at "
        "from sessions order by id limit 1"
    ).fetchone()
    model = json.loads(sess[4])
    domains = dict((d["letter"], d["title"]) for d in model["domains"])

    tail = [r for r in rows if r[0] >= 11]
    last = by_id[len(rows)]

    m = {}
    m["steps"] = len(rows)
    m["session"] = "%d / %s / %s / %d" % (sess[0], sess[1], sess[2], sess[3])
    m["model"] = model["name"]
    m["span"] = "%s -> %s" % (sess[5], sess[6])
    for n in (1, 2, 3, 8, 9, 10):
        r = by_id[n]
        m["step%d" % n] = "%s / %s / %s / %s -> %s" % (r[1], r[2], r[3], r[4], r[5])
    m["steps4_7"] = " / ".join("%s %s %s" % (r[1], r[2], r[3]) for r in rows[3:7])
    m["tail"] = (
        len(tail),
        all(r[1] == "M" and r[4] == "Freedom" and r[5] == "Freedom"
            and r[3] == "No-way" and r[6] == 1 for r in tail),
    )
    m["undecided"] = (sum(1 for r in rows if r[6]), max(r[0] for r in rows if not r[6]))
    m["domains"] = domains
    m["available"] = last[7]
    m["blocked"] = last[8]
    m["detail"] = last[9]
    m["old_pair"] = 4 + 162
    m["block"] = tally.get("block")
    m["moved"] = tally.get("moved")
    m["same"] = tally.get("same")
    return m


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", default=DEFAULT_DB, help="path to MAKED's maked.db")
    ap.add_argument("--ledger", default=DEFAULT_LEDGER, help="the QA ledger")
    args = ap.parse_args()

    db = Path(args.db)
    if not db.is_file():
        print("no database at %s" % db, file=sys.stderr)
        return 1

    ledger_path = Path(args.ledger)
    if not ledger_path.is_file():
        print("no ledger at %s" % ledger_path, file=sys.stderr)
        return 1
    ledger = norm(ledger_path.read_text(encoding="utf-8"))

    m = measure(db)
    failures = []

    def check(label, got, want):
        ok = got == want
        if not ok:
            failures.append(label)
        print("%-4s %-44s got %-22s want %s" % ("OK" if ok else "FAIL", label, got, want))

    print("THE RECORD")
    check("the steps", m["steps"], 165)
    check("the session", m["session"], "1 / First exploration / structured / 165")
    check("the model", m["model"], "MAKED (pyroduct)")
    check("the span", m["span"],
          "2026-12-12T04:01:53Z -> 2026-12-12T04:02:07Z")
    check("step 1", m["step1"], "M / act / Moved / Standing -> Freedom")
    check("step 2", m["step2"], "D / occasion / No-way / Encounter -> Encounter")
    check("step 3", m["step3"], "D / hold / Converge / Encounter -> Encounter")
    check("steps 4-7", m["steps4_7"],
          "E unveil No-way / E feedback No-way / E act No-way / E cobeing No-way")
    check("step 8", m["step8"], "E / hold / Moved / Honor -> Habit")
    check("step 9", m["step9"], "A / unveil / Moved / Evil -> Shame")
    check("step 10", m["step10"], "K / act / Converge / Cultivation -> Cultivation")
    check("the tail: count, all M/Freedom/No-way/undecided", m["tail"], (155, True))
    check("the undecided rows and the last plain step", m["undecided"], (155, 10))
    check("the five domains", m["domains"],
          {"M": "Model", "D": "Data", "E": "Experience", "A": "Attack", "K": "Knowledge"})
    check("the stopping point's slot", m["available"], "occasion")
    check("the stopping point's blocked slots", m["blocked"],
          "orientation,antecedent,act,feedback,hold,cobeing,unveil")
    check("the stopping point's detail", m["detail"],
          "No road from Freedom through Holding")
    check("the old pair's sum", m["old_pair"], 166)
    check("the corrected tally", (m["block"], m["moved"], m["same"]), (160, 3, 2))
    check("the corrected tally sums to the step count",
          m["block"] + m["moved"] + m["same"], 165)

    print()
    print("THE LEDGER SAYS")
    for label, wording in CLAIMS:
        ok = norm(wording) in ledger
        if not ok:
            failures.append("ledger: " + label)
        print("%-4s %s" % ("OK" if ok else "FAIL", label))

    print()
    if failures:
        print("FAILED: %d claim(s) -- %s" % (len(failures), "; ".join(failures)))
        return 1
    print("ALL CLAIMS HOLD: the ledger's words and MAKED's records agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
