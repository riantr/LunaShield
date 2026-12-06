#!/usr/bin/env python3
"""Generate the taint probe corpus under `scripts/qa/taint/probes/`.

The probes are the END-TO-END half of the taint measurement. The unit tests
in `libs/taint` drive the analysis with a hand-made spec and hand-made
sources; these drive it with the REAL `taint.json` and the REAL rule pack --
the half a unit test cannot reach, because the rule pack decides whether the
rule fires at all and the manifest decides what counts as a source.

Each probe is a DIRECTORY holding one file, because the scan CLI skips a
target that is a single file ("0 scanned, 1 skipped").

The corpus is GENERATED, not hand-edited, for the same reason the rule pack
is: the file that holds the probes is the one that holds the intent, and the
probes follow it. Run it after editing a probe list:

    python scripts/qa/gen_taint_probes.py

and check the tree is clean afterwards -- a probe that was edited in place
instead of generated is a probe the next run overwrites.
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROBES = os.path.join(HERE, "taint", "probes")

P = {}

# --- the parameter is a source, whatever it is called ------------------------
P["param/param_user/main.py"] = (
    "def handle(user):\n"
    "    command = user\n"
    "    eval(command)\n"
)
P["param/param_user_input/main.py"] = (
    "def handle(user_input):\n"
    "    command = user_input\n"
    "    eval(command)\n"
)

# --- one hop, per grammar ---------------------------------------------------
P["hop/py_direct/main.py"] = "def f(user):\n    eval(user)\n"
P["hop/py_alias/main.py"] = (
    "def f(user):\n    command = user\n    eval(command)\n"
)
P["hop/py_sanitized/main.py"] = "def f(user):\n    eval(escape(user))\n"
P["hop/js_direct/main.js"] = "function f(user) {\n  eval(user);\n}\n"
P["hop/js_alias/main.js"] = (
    "function f(user) {\n  const c = user;\n  eval(c);\n}\n"
)
P["hop/js_sanitized/main.js"] = (
    "function f(user) {\n  eval(escapeHtml(user));\n}\n"
)
P["hop/c_alias/main.c"] = (
    "void f(char *u) {\n  char *c = u;\n  fopen(c, \"r\");\n}\n"
)
P["hop/c_local/main.c"] = (
    "void f(void) {\n  char n[8];\n  fopen(n, \"r\");\n}\n"
)
P["hop/mb_alias/main.mbt"] = (
    "fn f(user : String) {\n  let c = user\n  @process.run(c, args=[])\n}\n"
)

# --- MoonBit, separated -----------------------------------------------------
P["moonbit/mb_direct/main.mbt"] = (
    "fn f(user : String) {\n  @process.run(user, args=[])\n}\n"
)
P["moonbit/mb_noarg/main.mbt"] = "fn f() {\n  @process.run()\n}\n"
P["moonbit/mb_litarg/main.mbt"] = "fn f() {\n  @process.run(\"ls -l\")\n}\n"

# --- generic functions ------------------------------------------------------
P["generic/mb_generic/main.mbt"] = (
    "fn f[T](u : T) {\n  let c = u\n  @process.run(c, args=[])\n}\n"
)
P["generic/ts_generic/main.ts"] = (
    "function f<T>(u: T) {\n  const c = u;\n  eval(c);\n}\n"
)

# --- how far the copy is ----------------------------------------------------
P["copy/py_two_hop/main.py"] = (
    "def f(user):\n    a = user\n    b = a\n    eval(b)\n"
)
P["copy/py_copy_sanitized/main.py"] = (
    "def f(user):\n    safe = escape(user)\n    eval(user)\n"
)
P["copy/py_sanitized_copy/main.py"] = (
    "def f(user):\n    safe = escape(user)\n    eval(safe)\n"
)
P["copy/js_member/main.js"] = (
    "function f(user) {\n  const o = { x: 1 };\n  o.x = user;\n  eval(o.x);\n}\n"
)
P["copy/js_member_fixed/main.js"] = (
    "function f(user) {\n  const o = { x: 1 };\n  o.x = \"fixed\";\n  eval(o.x);\n}\n"
)
P["copy/py_twice/main.py"] = "def f(user):\n    eval(user, user)\n"
P["copy/py_twice_sanitized/main.py"] = (
    "def f(user):\n    safe = escape(user)\n    eval(user, user)\n"
)

# --- a LABELLED argument is not a write target -----------------------------
# The command is built by the program; the tainted value rides along in the
# labelled argument. The command must not inherit the taint.
P["copy/mb_labelled_arg/main.mbt"] = (
    "fn f(user : String) {\n"
    "  let git = find_tool(\"git\")\n"
    "  @process.run(git, args=[\"clone\", user])\n"
    "}\n"
)
P["copy/py_keyword_arg/main.py"] = (
    "def f(user):\n"
    "    prog = build()\n"
    "    eval(prog, globals=user)\n"
)
# ... and a POSITIONAL argument still is: the call writes the tainted value
# into the name, and the name reaches the sink.
P["copy/c_positional_write/main.c"] = (
    "void f(char *path) {\n"
    "  char name[64];\n"
    "  memcpy(name, path, strlen(path));\n"
    "  fopen(name, \"r\");\n"
    "}\n"
)

# --- what the manifest's per-language NAME list decides ---------------------
# The convention is a NOUN PHRASE, spelled the way the language spells it:
# `user_path` in the snake_case languages, `userPath` in the camelCase ones.
# The C and Python rules also match a GETTER that spells the words
# (`get_user_path`), because the snake spelling contains the phrase.
P["source/c_userpath/main.c"] = (
    "void f(void) {\n  char *user_path = get_path();\n  fopen(user_path, \"r\");\n}\n"
)
P["source/c_userpath_getter/main.c"] = (
    "void f(void) {\n  char *p = get_user_path();\n  fopen(p, \"r\");\n}\n"
)
P["source/c_plain/main.c"] = (
    "void f(void) {\n  char *p = build_path();\n  fopen(p, \"r\");\n}\n"
)
P["source/py_userpath/main.py"] = (
    "def f():\n    user_path = get_path()\n    eval(user_path)\n"
)
P["source/py_userpath_getter/main.py"] = (
    "def f():\n    p = get_user_path()\n    eval(p)\n"
)
P["source/js_userpath/main.js"] = (
    "function f() {\n  const userPath = getPath();\n  eval(userPath);\n}\n"
)
P["source/ts_userpath/main.ts"] = (
    "function f() {\n  const userPath = getPath();\n  eval(userPath);\n}\n"
)
P["source/tsx_userpath/main.tsx"] = (
    "function f() {\n  const userPath = getPath();\n  eval(userPath);\n}\n"
)
P["source/java_userpath/Main.java"] = (
    "class Main {\n"
    "  void f() {\n"
    "    String userPath = getPath();\n"
    "    File file = new File(userPath);\n"
    "  }\n"
    "}\n"
)

# --- a name that says PATH is not a name that says USER INPUT ---------------
P["fp/mb_path_local/main.mbt"] = (
    "fn f() {\n  let path = \"/tmp/build/out\"\n  @process.run(path, args=[])\n}\n"
)
P["fp/py_path_local/main.py"] = (
    "def f():\n    path = \"/tmp/build/out\"\n    eval(path)\n"
)
P["fp/js_path_local/main.js"] = (
    "function f() {\n  const path = \"/tmp/build/out\";\n  eval(path);\n}\n"
)
P["fp/py_full_path/main.py"] = (
    "def f(root):\n    full_path = root + \"/out\"\n    eval(full_path)\n"
)
# A name that merely CONTAINS the source word is not the source word.
P["fp/java_valid_local/Main.java"] = (
    "class Main {\n"
    "  void f() {\n"
    "    String valid = \"x\";\n"
    "    Runtime.getRuntime().exec(valid);\n"
    "  }\n"
    "}\n"
)
P["fp/py_guid_local/main.py"] = (
    "def f():\n    guid = \"x\"\n    eval(guid)\n"
)
# ... but a name that IS about the input IS the source word, and the
# convention is deliberately broader there.
P["source/java_input_local/Main.java"] = (
    "class Main {\n"
    "  void f() {\n"
    "    String inputData = \"x\";\n"
    "    Runtime.getRuntime().exec(inputData);\n"
    "  }\n"
    "}\n"
)

# --- MoonBit's sanitizer must be visible to the analysis --------------------
P["sanitize/mb_sanitized/main.mbt"] = (
    "fn f(user : String) {\n  let c = escape_shell(user)\n  @process.run(c, args=[])\n}\n"
)
P["sanitize/mb_sanitized_inline/main.mbt"] = (
    "fn f(user : String) {\n  @process.run(escape_shell(user), args=[])\n}\n"
)
P["sanitize/mb_sanitized_copy/main.mbt"] = (
    "fn f(user : String) {\n  let safe = escape_shell(user)\n  @process.run(user, args=[])\n}\n"
)


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else HERE
    probes = os.path.join(root, "scripts", "qa", "taint", "probes")
    if os.path.abspath(probes) != os.path.abspath(PROBES):
        probes = PROBES
    count = 0
    for rel, text in sorted(P.items()):
        path = os.path.join(probes, rel.replace("/", os.sep))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        count += 1
    # The generator OWNS the directory: a probe that was renamed leaves its
    # old directory behind, and a stale probe is a probe that still runs and
    # still measures something nobody reads any more.
    wanted = {}
    for rel in P:
        probe_dir, _, name = rel.rpartition("/")
        wanted.setdefault(probe_dir, set()).add(name)
    stale = 0
    for group in sorted(os.listdir(probes)):
        group_dir = os.path.join(probes, group)
        if not os.path.isdir(group_dir):
            continue
        for name in sorted(os.listdir(group_dir)):
            probe_dir = os.path.join(group_dir, name)
            rel = "%s/%s" % (group, name)
            if os.path.isdir(probe_dir):
                if rel not in wanted:
                    shutil.rmtree(probe_dir)
                    stale += 1
                    continue
                keep = wanted[rel]
                for entry in sorted(os.listdir(probe_dir)):
                    if entry not in keep:
                        victim = os.path.join(probe_dir, entry)
                        if os.path.isdir(victim):
                            shutil.rmtree(victim)
                        else:
                            os.remove(victim)
                        stale += 1
            elif rel not in wanted:
                os.remove(probe_dir)
                stale += 1
    print(
        "wrote %d probes under %s (%d stale removed)"
        % (count, probes, stale)
    )


if __name__ == "__main__":
    main()
