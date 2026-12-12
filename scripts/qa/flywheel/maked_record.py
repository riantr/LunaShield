#!/usr/bin/env python3
"""The MAKED half of a QA round, read from the machine's own records.

A QA round's Experience half is a set of documents driven through MAKED. The
claim "the documents were driven, and the machine walked its ring" is a claim
about a RECORD, so it is checked against the record rather than against a
reading of it: this script opens MAKED's local database and prints the
session, the steps, the ring as the machine recorded it, and the outcome
tally.

The database lives in the MAKED tree, not in this one -- MAKED owns it and
this repository only reads it. `--db` points at it.

Usage:

    python scripts/qa/flywheel/maked_record.py \
        --db 'D:/src/MiniMax/Projects/MAKED_moonbit/maked.db'
"""

import argparse
import sqlite3
import sys
from pathlib import Path

DEFAULT_DB = r"D:\src\MiniMax\Projects\MAKED_moonbit\maked.db"

# The step fields the ledger's ring drawing is made of.
STEP_FIELDS = [
    "id",
    "domain",
    "slot",
    "outcome",
    "outcome_kind",
    "position_before",
    "position_after",
    "undecided",
    "available",
]


def _table(cur, name):
    return [r[1] for r in cur.execute("pragma table_info(%s)" % name).fetchall()]


def _session(cur, session_id):
    cols = _table(cur, "sessions")
    if "id" not in cols:
        return None
    row = cur.execute(
        "select id, name, mode, head_step_id, model, created_at, updated_at "
        "from sessions order by id limit 1"
    ).fetchone()
    return row


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", default=DEFAULT_DB, help="path to MAKED's maked.db")
    ap.add_argument(
        "--first",
        type=int,
        default=12,
        help="how many leading steps to print in full (default 12)",
    )
    args = ap.parse_args()

    db = Path(args.db)
    if not db.is_file():
        print("no database at %s" % db, file=sys.stderr)
        return 1

    con = sqlite3.connect(str(db))
    cur = con.cursor()

    if not _table(cur, "session_steps"):
        print("%s carries no session_steps table" % db, file=sys.stderr)
        return 1

    total = cur.execute("select count(*) from session_steps").fetchone()[0]
    session = _session(cur, None)
    if session is not None:
        print("THE SESSION")
        print("  id %s  name %r  mode %s" % (session[0], session[1], session[2]))
        print("  head step %s   model %s" % (session[3], session[4]))
        print("  span %s -> %s" % (session[5], session[6]))
        print()
    print("THE STEPS: %d" % total)
    print()

    print("THE OUTCOME TALLY")
    for value, n in cur.execute(
        "select outcome_kind, count(*) from session_steps "
        "group by outcome_kind order by 2 desc"
    ).fetchall():
        print("  %-20s %d" % (str(value), n))
    for value, n in cur.execute(
        "select outcome, count(*) from session_steps group by outcome order by 2 desc"
    ).fetchall():
        print("  %-40s %d" % (str(value)[:40], n))
    print()

    have = _table(cur, "session_steps")
    show = [f for f in STEP_FIELDS if f in have]
    rows = cur.execute(
        "select %s from session_steps order by id" % ", ".join(show)
    ).fetchall()
    by_name = {name: i for i, name in enumerate(show)}

    print("THE RING, AS THE RECORDS DRAW IT")
    for r in rows[: max(args.first, 0)]:
        print(
            "  id=%-4s %s/%-9s %-10s %s -> %s"
            % (
                r[by_name["id"]],
                r[by_name["domain"]],
                r[by_name["slot"]],
                r[by_name["outcome"]],
                r[by_name["position_before"]],
                r[by_name["position_after"]],
            )
        )
    if len(rows) > args.first:
        print("  ... %d more steps" % (len(rows) - args.first))
    print()

    print("THE STEPS THAT ADVANCED")
    for r in rows:
        if str(r[by_name["outcome_kind"]]).lower() in ("moved", "held"):
            print(
                "  id=%-4s %s/%-9s %-10s %s -> %s"
                % (
                    r[by_name["id"]],
                    r[by_name["domain"]],
                    r[by_name["slot"]],
                    r[by_name["outcome"]],
                    r[by_name["position_before"]],
                    r[by_name["position_after"]],
                )
            )
    print()

    undecided = sum(1 for r in rows if r[by_name["undecided"]])
    print("THE STOPPING POINT")
    print("  steps with undecided = 1: %d" % undecided)
    for r in rows[-3:]:
        print(
            "  id=%-4s %s/%-9s %-10s %s -> %s  undecided=%s"
            % (
                r[by_name["id"]],
                r[by_name["domain"]],
                r[by_name["slot"]],
                r[by_name["outcome"]],
                r[by_name["position_before"]],
                r[by_name["position_after"]],
                r[by_name["undecided"]],
            )
        )
    print()

    print("THE SLOT TALLY")
    for value, n in cur.execute(
        "select slot, count(*) from session_steps group by slot order by 2 desc"
    ).fetchall():
        print("  %-20s %d" % (str(value), n))
    return 0


if __name__ == "__main__":
    sys.exit(main())
